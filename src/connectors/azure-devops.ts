import { ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { parseMsdoSarif, parseSbomOrLockfile } from '../sbom/parsers.js';
import { extractFilesFromZip } from '../sbom/zip.js';
import type { MsdoToolSummary } from '../types.js';
import { acquireEntraToken, hasEntraCredentials, mergeRepositoryRecord, readEntraCredentials } from './shared.js';

// Official Microsoft Entra ID resource ID for Azure DevOps Services
const AZDO_ENTRA_SCOPE = '499b84ac-1321-427f-aa17-267ca6975798/.default';
const MAX_AZDO_PAGES = 10;

export function isAzureDevOpsConfigured(): boolean {
  if (!process.env.AZDO_ORG_URL?.trim()) return false;
  return Boolean(process.env.AZDO_PAT?.trim() || hasEntraCredentials(readEntraCredentials(['AZDO', 'AZURE'], ['AZDO_ACCESS_TOKEN'])));
}

async function resolveAzdoAuthHeader(fetchFn: FetchLike): Promise<string | null> {
  const staticToken = process.env.AZDO_ACCESS_TOKEN?.trim();
  if (staticToken) return `Bearer ${staticToken}`;

  const pat = process.env.AZDO_PAT?.trim();
  if (!pat) {
    const token = await acquireEntraToken(readEntraCredentials(['AZDO', 'AZURE']), AZDO_ENTRA_SCOPE, fetchFn);
    if (token) return `Bearer ${token}`;
  }
  return pat ? `Basic ${Buffer.from(`:${pat}`).toString('base64')}` : null;
}

function parseOrgName(orgUrl: string): string {
  try {
    const parsed = new URL(orgUrl);
    if (parsed.hostname.endsWith('.visualstudio.com')) return parsed.hostname.split('.')[0] || 'azdo';
    return parsed.pathname.split('/').filter(Boolean)[0] ?? 'azdo';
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
    if (continuationToken) url.searchParams.set('continuationToken', continuationToken);
    const res = await fetchFn(url.href, { headers, signal: AbortSignal.timeout(12000) });
    if (!res.ok) {
      if (page === 0) throw new Error(`Azure DevOps API returned HTTP ${res.status} for ${url.pathname}`);
      break;
    }
    const json = (await res.json()) as { value?: T[] };
    if (Array.isArray(json.value)) items.push(...json.value);
    const nextToken = res.headers.get('x-ms-continuationtoken')?.trim() || null;
    if (!nextToken || seenTokens.has(nextToken)) break;
    seenTokens.add(nextToken);
    continuationToken = nextToken;
  }
  return items;
}

async function fetchGhazdoAlertCounts(
  orgName: string,
  project: string,
  repoIdOrName: string,
  headers: Record<string, string>,
  fetchFn: FetchLike,
): Promise<{ enabled: boolean; dependency: number; code: number; secret: number }> {
  const baseUrl = `https://advsec.dev.azure.com/${encodeURIComponent(orgName)}/${encodeURIComponent(project)}/_apis/alert/repositories/${encodeURIComponent(repoIdOrName)}/alerts?criteria.states=active&top=100&api-version=7.2-preview.1`;
  try {
    const alerts = await fetchAzdoPaginated<{ alertType?: string; state?: string }>(baseUrl, headers, fetchFn);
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
    return { enabled: false, dependency: 0, code: 0, secret: 0 };
  }
}

async function fetchBuildArtifactFiles(
  orgUrl: string,
  project: string,
  buildId: number,
  artifactName: string,
  headers: Record<string, string>,
  fetchFn: FetchLike,
  matcher: (filename: string) => boolean,
): Promise<Array<{ name: string; text: string }>> {
  const artRes = await fetchFn(
    `${orgUrl}/${encodeURIComponent(project)}/_apis/build/builds/${buildId}/artifacts?artifactName=${encodeURIComponent(artifactName)}&api-version=7.1`,
    { headers, signal: AbortSignal.timeout(10000) },
  );
  if (!artRes.ok) return [];
  const artJson = (await artRes.json()) as { resource?: { downloadUrl?: string } };
  const downloadUrl = artJson.resource?.downloadUrl;
  if (!downloadUrl) return [];

  if (matcher(downloadUrl.split('?')[0] ?? downloadUrl)) {
    const res = await fetchFn(downloadUrl, { headers, signal: AbortSignal.timeout(12000) });
    if (res.ok) {
      return [{ name: downloadUrl.split('?')[0]?.split('/').pop() ?? 'manifest.spdx.json', text: await res.text() }];
    }
  }

  const zipRes = await fetchFn(downloadUrl, { headers, signal: AbortSignal.timeout(15000) });
  if (!zipRes.ok) return [];
  const extracted = extractFilesFromZip(new Uint8Array(await zipRes.arrayBuffer()), matcher);
  return extracted.map((e) => ({ name: e.name.split('/').pop() ?? e.name, text: e.content.toString('utf8') }));
}

export async function syncAzureDevOps(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; liveCveCheck?: boolean; project?: string } = {},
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

  try {
    const configuredProjects = (opts.project ?? process.env.AZDO_PROJECTS ?? process.env.AZDO_PROJECT ?? '')
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean);
    const projects =
      configuredProjects.length > 0
        ? configuredProjects
        : (await fetchAzdoPaginated<{ name?: string }>(`${orgUrl}/_apis/projects?api-version=7.1`, headers, fetchFn))
            .map((p) => p.name ?? '')
            .filter(Boolean);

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

      for (const r of repos.slice(0, 50)) {
        if (!r.name) continue;
        const fullName = `${orgName}/${r.name}`;
        const repoId = `azure-devops:${fullName}`;
        const existing = store.getRepository(repoId);

        const ghazdo = await fetchGhazdoAlertCounts(orgName, project, r.id ?? r.name, headers, fetchFn);
        if (ghazdo.enabled) ghazdoRepos += 1;

        let sarifTools: MsdoToolSummary[] = existing?.defenderPosture.sarifTools ?? [];
        let iacMisconfigurations = existing?.defenderPosture.iacMisconfigurations ?? 0;
        let msdoEnabled = existing?.defenderPosture.msdoEnabled ?? true;
        let msdoSecretCounts = 0;
        let sbomPayload: { name: string; text: string } | null = null;

        const buildsRes = await fetchFn(
          `${orgUrl}/${encodeURIComponent(project)}/_apis/build/builds?repositoryId=${encodeURIComponent(r.id ?? '')}&repositoryType=TfsGit&statusFilter=completed&$top=1&api-version=7.1`,
          { headers, signal: AbortSignal.timeout(10000) },
        );
        if (buildsRes.ok) {
          const buildId = ((await buildsRes.json()) as { value?: Array<{ id?: number }> }).value?.[0]?.id;
          if (buildId) {
            const [sbomFiles, sarifFiles] = await Promise.all([
              fetchBuildArtifactFiles(
                orgUrl,
                project,
                buildId,
                '_manifest',
                headers,
                fetchFn,
                (name) => /\.(spdx|cdx)\.json$/i.test(name) || /manifest\.spdx\.json$/i.test(name),
              ),
              fetchBuildArtifactFiles(
                orgUrl,
                project,
                buildId,
                'CodeAnalysisLogs',
                headers,
                fetchFn,
                (name) => /\.sarif$/i.test(name),
              ),
            ]);
            if (sbomFiles[0]) sbomPayload = sbomFiles[0];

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

        store.upsertRepository(
          mergeRepositoryRecord(existing, {
            id: repoId,
            platform: 'azure-devops',
            owner: orgName,
            name: r.name,
            fullName,
            url: r.webUrl ?? `${orgUrl}/${project}/_git/${r.name}`,
            defaultBranch: r.defaultBranch?.replace('refs/heads/', '') ?? 'main',
            visibility: 'private',
            stars: 0,
            defenderPosture: {
              connectorConfigured: existing?.defenderPosture.connectorConfigured ?? true,
              msdoEnabled,
              ghazdoEnabled: ghazdo.enabled || existing?.defenderPosture.ghazdoEnabled,
              codeScanningAlerts: ghazdo.enabled ? ghazdo.code : existing?.defenderPosture.codeScanningAlerts ?? 0,
              // Counts only; never persist matched secret snippets
              secretScanningAlerts: ghazdo.enabled
                ? ghazdo.secret
                : Math.max(existing?.defenderPosture.secretScanningAlerts ?? 0, msdoSecretCounts),
              dependabotAlerts: ghazdo.enabled ? ghazdo.dependency : existing?.defenderPosture.dependabotAlerts ?? 0,
              iacMisconfigurations,
              sarifTools,
            },
          }),
        );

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
