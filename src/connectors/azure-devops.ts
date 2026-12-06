import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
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

export async function syncAzureDevOps(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; project?: string } = {},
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
              msdoEnabled: existing?.defenderPosture.msdoEnabled ?? true,
              ghazdoEnabled: ghazdo.enabled || existing?.defenderPosture.ghazdoEnabled,
              codeScanningAlerts: ghazdo.enabled ? ghazdo.code : existing?.defenderPosture.codeScanningAlerts ?? 0,
              // Counts only; never persist matched secret snippets
              secretScanningAlerts: ghazdo.enabled ? ghazdo.secret : existing?.defenderPosture.secretScanningAlerts ?? 0,
              dependabotAlerts: ghazdo.enabled ? ghazdo.dependency : existing?.defenderPosture.dependabotAlerts ?? 0,
            },
          }),
        );
        synced += 1;
      }
    }

    return {
      status: 'success',
      synced,
      message: `Synced ${synced} Azure DevOps repos across ${projects.length} project(s) (${ghazdoRepos} GHAzDO-enabled). Push build SBOMs/SARIF via POST /v1/sboms.`,
    };
  } catch (err) {
    return { status: 'error', synced: 0, message: err instanceof Error ? err.message : String(err) };
  }
}
