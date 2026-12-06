import { ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { parseMsdoSarif, parseSbomOrLockfile } from '../sbom/parsers.js';
import { extractFilesFromZip } from '../sbom/zip.js';
import type { MsdoToolSummary, RepositoryRecord } from '../types.js';

// Official Microsoft Entra ID resource ID for Azure DevOps Services
const AZDO_ENTRA_SCOPE = '499b84ac-1321-427f-aa17-267ca6975798/.default';
const MAX_AZDO_PAGES = 10;

export function isAzureDevOpsConfigured(): boolean {
  const hasOrg = Boolean(process.env.AZDO_ORG_URL?.trim());
  const hasAuth = Boolean(
    process.env.AZDO_PAT?.trim() ||
      process.env.AZDO_ACCESS_TOKEN?.trim() ||
      ((process.env.AZDO_TENANT_ID?.trim() || process.env.AZURE_TENANT_ID?.trim()) &&
        (process.env.AZDO_CLIENT_ID?.trim() || process.env.AZURE_CLIENT_ID?.trim()) &&
        (process.env.AZDO_CLIENT_SECRET?.trim() || process.env.AZURE_CLIENT_SECRET?.trim())),
  );
  return hasOrg && hasAuth;
}

async function resolveAzdoAuthHeader(fetchFn: FetchLike): Promise<string | null> {
  if (process.env.AZDO_ACCESS_TOKEN?.trim()) {
    return `Bearer ${process.env.AZDO_ACCESS_TOKEN.trim()}`;
  }

  const tenantId = process.env.AZDO_TENANT_ID?.trim() || process.env.AZURE_TENANT_ID?.trim();
  const clientId = process.env.AZDO_CLIENT_ID?.trim() || process.env.AZURE_CLIENT_ID?.trim();
  const clientSecret = process.env.AZDO_CLIENT_SECRET?.trim() || process.env.AZURE_CLIENT_SECRET?.trim();
  if (tenantId && clientId && clientSecret && !process.env.AZDO_PAT?.trim()) {
    const body = new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: 'client_credentials',
      scope: AZDO_ENTRA_SCOPE,
    });
    const res = await fetchFn(
      `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        signal: AbortSignal.timeout(10000),
      },
    );
    if (res.ok) {
      const data = (await res.json()) as { access_token?: string };
      if (data.access_token) return `Bearer ${data.access_token}`;
    }
  }

  const pat = process.env.AZDO_PAT?.trim();
  if (pat) {
    return `Basic ${Buffer.from(`:${pat}`).toString('base64')}`;
  }
  return null;
}

function parseOrgName(orgUrl: string): string {
  try {
    const parsed = new URL(orgUrl);
    if (parsed.hostname.endsWith('.visualstudio.com')) {
      return parsed.hostname.split('.')[0] || 'azdo';
    }
    const segs = parsed.pathname.split('/').filter(Boolean);
    return segs[0] ?? 'azdo';
  } catch {
    return orgUrl.split('/').filter(Boolean).pop() ?? 'azdo';
  }
}

async function fetchAzdoPaginated<T>(
  baseUrl: string,
  headers: Record<string, string>,
  fetchFn: FetchLike,
): Promise<T[]> {
  const items: T[] = [];
  let continuationToken: string | null = null;
  const seenTokens = new Set<string>();

  for (let page = 0; page < MAX_AZDO_PAGES; page += 1) {
    const url = new URL(baseUrl);
    if (continuationToken) {
      url.searchParams.set('continuationToken', continuationToken);
    }
    const res = await fetchFn(url.href, { headers, signal: AbortSignal.timeout(12000) });
    if (!res.ok) {
      if (page === 0) throw new Error(`Azure DevOps API returned HTTP ${res.status} for ${url.pathname}`);
      break;
    }
    const json = (await res.json()) as { value?: T[] };
    if (Array.isArray(json.value)) {
      items.push(...json.value);
    }
    const nextToken = res.headers.get('x-ms-continuationtoken')?.trim() || null;
    if (!nextToken || seenTokens.has(nextToken)) break;
    seenTokens.add(nextToken);
    continuationToken = nextToken;
  }

  return items;
}

interface GhazdoAlert {
  alertId?: number;
  id?: number;
  alertType?: string;
  severity?: string;
  state?: string;
  title?: string;
}

/**
 * Fetches GitHub Advanced Security for Azure DevOps (GHAzDO) alert counts from
 * `https://advsec.dev.azure.com/{org}/{project}/_apis/alert/repositories/{repo}/alerts?api-version=7.2-preview.1`
 * Following Ironbark's Secret Handling Policy, secret alerts record counts ONLY and discard secret details.
 */
async function fetchGhazdoAlertCounts(
  orgName: string,
  project: string,
  repoIdOrName: string,
  headers: Record<string, string>,
  fetchFn: FetchLike,
): Promise<{ enabled: boolean; dependency: number; code: number; secret: number }> {
  const baseUrl = `https://advsec.dev.azure.com/${encodeURIComponent(orgName)}/${encodeURIComponent(project)}/_apis/alert/repositories/${encodeURIComponent(repoIdOrName)}/alerts?criteria.states=active&top=100&api-version=7.2-preview.1`;
  try {
    const alerts = await fetchAzdoPaginated<GhazdoAlert>(baseUrl, headers, fetchFn);
    let dependency = 0;
    let code = 0;
    let secret = 0;
    for (const a of alerts) {
      const state = (a.state ?? 'active').toLowerCase();
      if (state !== 'active' && state !== 'open') continue;
      const t = (a.alertType ?? '').toLowerCase();
      if (t === 'dependency') dependency += 1;
      else if (t === 'code') code += 1;
      else if (t === 'secret') secret += 1;
    }
    return { enabled: true, dependency, code, secret };
  } catch {
    // GHAzDO may not be licensed/enabled on every repo; gracefully fall back
    return { enabled: false, dependency: 0, code: 0, secret: 0 };
  }
}

async function downloadArtifactMatchingFiles(
  downloadUrl: string,
  headers: Record<string, string>,
  fetchFn: FetchLike,
  matcher: (filename: string) => boolean,
  directFileFallbackSubPaths: string[] = [],
): Promise<Array<{ name: string; text: string }>> {
  // 1. Direct JSON/SARIF URL (e.g., custom file container URL or test fixture)
  if (matcher(downloadUrl.split('?')[0] ?? downloadUrl)) {
    const res = await fetchFn(downloadUrl, { headers, signal: AbortSignal.timeout(12000) });
    if (res.ok) {
      const name = downloadUrl.split('?')[0]?.split('/').pop() ?? 'manifest.spdx.json';
      return [{ name, text: await res.text() }];
    }
  }

  // 2. Try Azure DevOps single-file download (`?format=file&subPath=...`) when applicable
  if (directFileFallbackSubPaths.length > 0 && downloadUrl.includes('format=zip')) {
    for (const subPath of directFileFallbackSubPaths) {
      const fileUrl = new URL(downloadUrl);
      fileUrl.searchParams.set('format', 'file');
      fileUrl.searchParams.set('subPath', subPath);
      const res = await fetchFn(fileUrl.href, { headers, signal: AbortSignal.timeout(10000) });
      if (res.ok) {
        const text = await res.text();
        if (text.trim().startsWith('{')) {
          return [{ name: subPath.split('/').pop() ?? 'manifest.spdx.json', text }];
        }
      }
    }
  }

  // 3. Download standard Azure DevOps ZIP artifact and extract matching SBOM/SARIF files
  const zipRes = await fetchFn(downloadUrl, { headers, signal: AbortSignal.timeout(15000) });
  if (!zipRes.ok) return [];
  const bytes = new Uint8Array(await zipRes.arrayBuffer());
  const extracted = extractFilesFromZip(bytes, matcher);
  return extracted.map((e) => ({ name: e.name.split('/').pop() ?? e.name, text: e.content.toString('utf8') }));
}

export async function syncAzureDevOps(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; liveCveCheck?: boolean; project?: string; maxReposPerProject?: number } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  if (!isAzureDevOpsConfigured()) {
    return {
      status: 'not_configured',
      synced: 0,
      message:
        'Configure AZDO_ORG_URL and either Entra ID credentials (AZDO_TENANT_ID/CLIENT_ID/CLIENT_SECRET or AZDO_ACCESS_TOKEN) or AZDO_PAT.',
    };
  }

  const orgUrl = process.env.AZDO_ORG_URL!.trim().replace(/\/$/, '');
  const orgName = parseOrgName(orgUrl);
  const authHeader = await resolveAzdoAuthHeader(fetchFn);
  if (!authHeader) {
    return { status: 'error', synced: 0, message: 'Failed to resolve Azure DevOps Entra ID OAuth token or PAT.' };
  }

  const headers = { Authorization: authHeader, Accept: 'application/json' };
  const maxRepos = opts.maxReposPerProject ?? 50;

  try {
    // Resolve project list: explicit option > AZDO_PROJECTS > AZDO_PROJECT > discover all projects
    let projects: string[] = [];
    const configuredProjects = (opts.project ?? process.env.AZDO_PROJECTS ?? process.env.AZDO_PROJECT ?? '')
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean);

    if (configuredProjects.length > 0) {
      projects = configuredProjects;
    } else {
      const discovered = await fetchAzdoPaginated<{ name?: string }>(`${orgUrl}/_apis/projects?api-version=7.1`, headers, fetchFn);
      projects = discovered.map((p) => p.name ?? '').filter(Boolean);
    }

    if (projects.length === 0) {
      return { status: 'error', synced: 0, message: 'No Azure DevOps projects found or configured.' };
    }

    let synced = 0;
    let sbomsIngested = 0;
    let sarifIngested = 0;
    let ghazdoRepos = 0;

    for (const project of projects) {
      const repos = await fetchAzdoPaginated<{ id?: string; name?: string; webUrl?: string; defaultBranch?: string }>(
        `${orgUrl}/${encodeURIComponent(project)}/_apis/git/repositories?api-version=7.1`,
        headers,
        fetchFn,
      );

      for (const r of repos.slice(0, maxRepos)) {
        if (!r.name) continue;
        const fullName = `${orgName}/${r.name}`;
        const repoId = `azure-devops:${fullName}`;
        const existing = store.getRepository(repoId);

        // 1. Pull GitHub Advanced Security for Azure DevOps (GHAzDO) alert counts (dependency, code, secret counts only)
        const ghazdo = await fetchGhazdoAlertCounts(orgName, project, r.id ?? r.name, headers, fetchFn);
        if (ghazdo.enabled) ghazdoRepos += 1;

        let sarifTools: MsdoToolSummary[] = existing?.defenderPosture.sarifTools ?? [];
        let iacMisconfigurations = existing?.defenderPosture.iacMisconfigurations ?? 0;
        let msdoEnabled = existing?.defenderPosture.msdoEnabled ?? true;
        let msdoSecretCounts = 0;

        // 2. Check latest completed build for `_manifest` (ManifestGeneratorTask@0) and `CodeAnalysisLogs` (MicrosoftSecurityDevOps@1)
        const buildsRes = await fetchFn(
          `${orgUrl}/${encodeURIComponent(project)}/_apis/build/builds?repositoryId=${encodeURIComponent(r.id ?? '')}&repositoryType=TfsGit&statusFilter=completed&$top=1&api-version=7.1`,
          { headers, signal: AbortSignal.timeout(10000) },
        );

        let sbomPayload: { name: string; text: string } | null = null;
        if (buildsRes.ok) {
          const builds = (await buildsRes.json()) as { value?: Array<{ id?: number }> };
          const buildId = builds.value?.[0]?.id;
          if (buildId) {
            // 2a. _manifest artifact (SPDX 2.2 / 3.0 or CycloneDX)
            const artRes = await fetchFn(
              `${orgUrl}/${encodeURIComponent(project)}/_apis/build/builds/${buildId}/artifacts?artifactName=_manifest&api-version=7.1`,
              { headers, signal: AbortSignal.timeout(10000) },
            );
            if (artRes.ok) {
              const artJson = (await artRes.json()) as { resource?: { downloadUrl?: string } };
              const dl = artJson.resource?.downloadUrl;
              if (dl) {
                const sbomFiles = await downloadArtifactMatchingFiles(
                  dl,
                  headers,
                  fetchFn,
                  (name) => /\.(spdx|cdx)\.json$/i.test(name) || /manifest\.spdx\.json$/i.test(name),
                  ['/spdx_2.2/manifest.spdx.json', '/_manifest/spdx_2.2/manifest.spdx.json'],
                );
                if (sbomFiles[0]) sbomPayload = sbomFiles[0];
              }
            }

            // 2b. CodeAnalysisLogs artifact (MicrosoftSecurityDevOps@1 / Ironbark SARIF)
            const sarifArtRes = await fetchFn(
              `${orgUrl}/${encodeURIComponent(project)}/_apis/build/builds/${buildId}/artifacts?artifactName=CodeAnalysisLogs&api-version=7.1`,
              { headers, signal: AbortSignal.timeout(10000) },
            );
            if (sarifArtRes.ok) {
              const sarifArtJson = (await sarifArtRes.json()) as { resource?: { downloadUrl?: string } };
              const dl = sarifArtJson.resource?.downloadUrl;
              if (dl) {
                const sarifFiles = await downloadArtifactMatchingFiles(
                  dl,
                  headers,
                  fetchFn,
                  (name) => /\.sarif$/i.test(name),
                );
                const mergedTools: MsdoToolSummary[] = [];
                let totalIac = 0;
                for (const sf of sarifFiles) {
                  try {
                    const summary = parseMsdoSarif(sf.text);
                    mergedTools.push(...summary.tools);
                    totalIac += summary.iacFindingsCount;
                    msdoSecretCounts += summary.secretFindingsCount;
                    sarifIngested += 1;
                  } catch {
                    // Skip invalid SARIF file
                  }
                }
                if (mergedTools.length > 0) {
                  sarifTools = mergedTools;
                  iacMisconfigurations = totalIac;
                  msdoEnabled = true;
                }
              }
            }
          }
        }

        const record: RepositoryRecord = {
          id: repoId,
          platform: 'azure-devops',
          owner: orgName,
          name: r.name,
          fullName,
          url: r.webUrl ?? `${orgUrl}/${project}/_git/${r.name}`,
          defaultBranch: r.defaultBranch?.replace('refs/heads/', '') ?? 'main',
          visibility: 'private',
          primaryLanguage: existing?.primaryLanguage ?? null,
          stars: 0,
          defenderPosture: {
            connectorConfigured: existing?.defenderPosture.connectorConfigured ?? true,
            msdoEnabled,
            ghazdoEnabled: ghazdo.enabled || existing?.defenderPosture.ghazdoEnabled,
            devopsConnectorName: existing?.defenderPosture.devopsConnectorName ?? null,
            codeScanningAlerts: ghazdo.enabled ? ghazdo.code : existing?.defenderPosture.codeScanningAlerts ?? 0,
            // Counts only; never persist matched secret snippets
            secretScanningAlerts: ghazdo.enabled
              ? ghazdo.secret
              : Math.max(existing?.defenderPosture.secretScanningAlerts ?? 0, msdoSecretCounts),
            dependabotAlerts: ghazdo.enabled ? ghazdo.dependency : existing?.defenderPosture.dependabotAlerts ?? 0,
            iacMisconfigurations,
            sarifTools,
          },
          riskScore: existing?.riskScore ?? 0,
          worstSeverity: existing?.worstSeverity ?? 'none',
          cheapestAttackPath: existing?.cheapestAttackPath ?? null,
          latestSbomId: existing?.latestSbomId ?? null,
          componentCount: existing?.componentCount ?? 0,
          affectedComponentCount: existing?.affectedComponentCount ?? 0,
          kevCount: existing?.kevCount ?? 0,
          lastScannedAt: new Date().toISOString(),
          syntheticDemo: false,
        };
        store.upsertRepository(record);

        if (sbomPayload) {
          try {
            const parsed = parseSbomOrLockfile(sbomPayload.text, sbomPayload.name);
            await ingestSbomIntoEstate(store, parsed, {
              repository: fullName,
              platform: 'azure-devops',
              sourceType: 'azure-devops-pipeline',
              live: opts.liveCveCheck ?? false,
              fetchFn,
            });
            sbomsIngested += 1;
          } catch {
            // Preserve repo record even if SBOM parse fails
          }
        }

        synced += 1;
      }
    }

    return {
      status: 'success',
      synced,
      message: `Synced ${synced} Azure DevOps repos across ${projects.length} project(s) (${sbomsIngested} SBOMs, ${sarifIngested} MSDO SARIFs, ${ghazdoRepos} GHAzDO-enabled).`,
    };
  } catch (err) {
    return { status: 'error', synced: 0, message: err instanceof Error ? err.message : String(err) };
  }
}
