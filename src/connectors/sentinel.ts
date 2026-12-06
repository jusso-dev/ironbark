import { gzipSync } from 'node:zlib';
import { z } from 'zod';
import type { FetchLike } from '../cve/http.js';
import { normalizeSeverityLabel } from '../cve/risk.js';
import type { IronbarkStore } from '../db/database.js';
import { extractCveIds, type LiveIncident, type Severity } from '../types.js';
import { acquireEntraToken, collectODataPages, readEntraCredentials, type EntraCredentials } from './shared.js';

const ARM_ORIGIN = 'https://management.azure.com';
const LOG_ANALYTICS_ORIGIN = 'https://api.loganalytics.azure.com';
const ARM_SCOPE = 'https://management.azure.com/.default';
const MONITOR_SCOPE = 'https://monitor.azure.com/.default';
const LOG_ANALYTICS_SCOPE = 'https://api.loganalytics.azure.com/.default';
const SENTINEL_ARM_API_VERSION = '2024-09-01';
const LOGS_INGESTION_API_VERSION = '2023-01-01';
const MAX_DCR_CHUNK_BYTES = 850_000;

interface SentinelConfig {
  creds: EntraCredentials;
  monitorAccessToken: string | null;
  logAnalyticsAccessToken: string | null;
  subscriptionId: string | null;
  resourceGroup: string | null;
  workspaceName: string | null;
  workspaceId: string | null;
  dceEndpoint: string | null;
  dcrImmutableId: string | null;
  dcrStreamName: string;
  watchlistAlias: string;
}

function readSentinelConfig(): SentinelConfig {
  return {
    creds: readEntraCredentials(['SENTINEL', 'AZURE'], ['SENTINEL_ACCESS_TOKEN', 'AZURE_ACCESS_TOKEN']),
    monitorAccessToken: process.env.SENTINEL_MONITOR_ACCESS_TOKEN?.trim() || null,
    logAnalyticsAccessToken: process.env.SENTINEL_LOG_ANALYTICS_TOKEN?.trim() || null,
    subscriptionId: process.env.SENTINEL_SUBSCRIPTION_ID?.trim() || process.env.AZURE_SUBSCRIPTION_ID?.trim() || null,
    resourceGroup: process.env.SENTINEL_RESOURCE_GROUP?.trim() || null,
    workspaceName: process.env.SENTINEL_WORKSPACE_NAME?.trim() || null,
    workspaceId: process.env.SENTINEL_WORKSPACE_ID?.trim() || null,
    dceEndpoint: process.env.SENTINEL_DCE_ENDPOINT?.trim() || null,
    dcrImmutableId: process.env.SENTINEL_DCR_IMMUTABLE_ID?.trim() || null,
    dcrStreamName: process.env.SENTINEL_DCR_STREAM_NAME?.trim() || 'Custom-IronbarkFindings_CL',
    watchlistAlias: process.env.SENTINEL_WATCHLIST_ALIAS?.trim() || 'IronbarkEstateVulnerabilities',
  };
}

export function isSentinelConfigured(): boolean {
  const cfg = readSentinelConfig();
  const hasAuth = Boolean(
    cfg.creds.staticToken ||
      cfg.monitorAccessToken ||
      cfg.logAnalyticsAccessToken ||
      (cfg.creds.tenantId && cfg.creds.clientId && cfg.creds.clientSecret),
  );
  const hasWorkspaceArm = Boolean(cfg.subscriptionId && cfg.resourceGroup && cfg.workspaceName);
  const hasLogsDcr = Boolean(cfg.dceEndpoint && cfg.dcrImmutableId);
  return hasAuth && (hasWorkspaceArm || hasLogsDcr || Boolean(cfg.workspaceId));
}

function getSentinelToken(cfg: SentinelConfig, scope: string, fetchFn: FetchLike): Promise<string | null> {
  const override =
    scope === MONITOR_SCOPE
      ? cfg.monitorAccessToken
      : scope === LOG_ANALYTICS_SCOPE
        ? cfg.logAnalyticsAccessToken
        : cfg.creds.staticToken;
  return acquireEntraToken({ ...cfg.creds, staticToken: null }, scope, fetchFn, override);
}

function validateDceOrigin(rawEndpoint: string): URL {
  const url = new URL(rawEndpoint.startsWith('http') ? rawEndpoint : `https://${rawEndpoint}`);
  const allowedHost =
    url.hostname.endsWith('.ingest.monitor.azure.com') ||
    url.hostname.endsWith('.ingest.monitor.azure.us') ||
    url.hostname.endsWith('.ingest.monitor.azure.cn');
  if (url.protocol !== 'https:' || !allowedHost) {
    throw new Error(`Invalid Sentinel DCE endpoint host: ${url.hostname}. Expected https://<name>.<region>.ingest.monitor.azure.com`);
  }
  return url;
}

function csvEscape(value: string | number | boolean | null | undefined): string {
  const raw = value === null || value === undefined ? '' : String(value);
  return /[",\r\n]/.test(raw) ? `"${raw.replace(/"/g, '""')}"` : raw;
}

function mapSentinelSeverity(raw: string | null | undefined): Severity {
  if (raw?.trim().toLowerCase() === 'informational') return 'low';
  return normalizeSeverityLabel(raw) ?? 'medium';
}

async function sentinelSend(
  fetchFn: FetchLike,
  url: string,
  init: RequestInit,
  apiLabel: string,
): Promise<string | null> {
  const res = await fetchFn(url, { ...init, signal: AbortSignal.timeout(15000) });
  if (res.ok) return null;
  const detail = await res.text().catch(() => '');
  return `${apiLabel} returned HTTP ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ''}`;
}

interface SentinelFindingRecord {
  TimeGenerated: string;
  RecordType: 'cve_exposure' | 'escalation';
  CveId: string;
  Title: string;
  Severity: Severity;
  CvssScore: number | null;
  EpssScore: number | null;
  CisaKev: boolean;
  MsrcExploitability: string;
  MsrcKbArticles: string;
  PwnWatchLive: boolean;
  ConsensusStatus: string;
  AffectedRepoCount: number;
  AffectedAssetCount: number;
  AffectedRepos: string;
  AffectedAssets: string;
  PackagePurls: string;
  FixedVersions: string;
  SourceUrl: string;
}

function buildCveExposureRows(store: IronbarkStore, limit = 500): SentinelFindingRecord[] {
  const now = new Date().toISOString();
  const records: SentinelFindingRecord[] = [];
  for (const cve of store.listCves({ limit })) {
    const blast = store.getEstateBlastRadius(cve.cveId);
    if (blast.repositories.length === 0 && blast.assets.length === 0 && !cve.cisaKev && cve.pwnWatchIncidents.length === 0) {
      continue;
    }
    const fixedSet = new Set<string>([
      ...cve.msrcFixedBuilds,
      ...(cve.cveNow?.fixedIn ?? []),
      ...blast.repositories.flatMap((r) => r.fixedVersions),
    ]);
    const pkgPurls = Array.from(
      new Set([
        ...blast.repositories.map((r) => `${r.packageName}@${r.version}`),
        ...blast.assets.map((a) => `${a.packageName}@${a.version}`),
      ]),
    );
    records.push({
      TimeGenerated: now,
      RecordType: 'cve_exposure',
      CveId: cve.cveId,
      Title: cve.title,
      Severity: cve.severity,
      CvssScore: cve.cvssScore,
      EpssScore: cve.epssScore,
      CisaKev: cve.cisaKev,
      MsrcExploitability: cve.msrcExploitability ?? '',
      MsrcKbArticles: cve.msrcKbArticles.join(';'),
      PwnWatchLive: cve.pwnWatchIncidents.some((p) => p.status === 'live'),
      ConsensusStatus: cve.consensusStatus,
      AffectedRepoCount: blast.repositories.length,
      AffectedAssetCount: blast.assets.length,
      AffectedRepos: blast.repositories.map((r) => r.fullName).join(';'),
      AffectedAssets: blast.assets.map((a) => a.name).join(';'),
      PackagePurls: pkgPurls.join(';'),
      FixedVersions: Array.from(fixedSet).join(';'),
      SourceUrl: `https://nvd.nist.gov/vuln/detail/${cve.cveId}`,
    });
  }
  return records;
}

export function buildSentinelLogsPayload(store: IronbarkStore): SentinelFindingRecord[] {
  const records = buildCveExposureRows(store);
  for (const esc of store.listEscalations({ scope: 'estate', limit: 100 })) {
    records.push({
      TimeGenerated: esc.occurredAt,
      RecordType: 'escalation',
      CveId: esc.cveId,
      Title: esc.title,
      Severity: esc.severity,
      CvssScore: null,
      EpssScore: null,
      CisaKev: esc.kind === 'cisa_kev_added',
      MsrcExploitability: esc.kind === 'msrc_exploitation_detected' ? 'Exploitation Detected' : '',
      MsrcKbArticles: '',
      PwnWatchLive: esc.kind === 'pwnwatch_live_incident',
      ConsensusStatus: esc.kind,
      AffectedRepoCount: esc.affectedRepos,
      AffectedAssetCount: esc.affectedAssets,
      AffectedRepos: '',
      AffectedAssets: '',
      PackagePurls: '',
      FixedVersions: '',
      SourceUrl: esc.url ?? '',
    });
  }
  return records;
}

export function buildSentinelWatchlistCsv(store: IronbarkStore): {
  csv: string;
  rowCount: number;
  itemsSearchKey: 'CveId';
} {
  const header = [
    'CveId', 'Severity', 'CvssScore', 'EpssScore', 'CisaKev', 'MsrcExploitability', 'MsrcKbs',
    'PwnWatchLive', 'ConsensusStatus', 'AffectedRepoCount', 'AffectedAssetCount',
    'AffectedRepos', 'AffectedAssets', 'FixedVersions',
  ];
  const rows = buildCveExposureRows(store);
  const lines = [
    header.join(','),
    ...rows.map((r) =>
      [
        r.CveId, r.Severity, r.CvssScore ?? '', r.EpssScore ?? '', r.CisaKev, r.MsrcExploitability,
        r.MsrcKbArticles, r.PwnWatchLive, r.ConsensusStatus, r.AffectedRepoCount,
        r.AffectedAssetCount, r.AffectedRepos, r.AffectedAssets, r.FixedVersions,
      ]
        .map(csvEscape)
        .join(','),
    ),
  ];
  return { csv: `${lines.join('\r\n')}\r\n`, rowCount: rows.length, itemsSearchKey: 'CveId' };
}

const sentinelIncidentSchema = z.object({
  id: z.string().optional(),
  name: z.string().min(1),
  properties: z.object({
    title: z.string().nullish(),
    description: z.string().nullish(),
    severity: z.string().nullish(),
    status: z.string().nullish(),
    incidentNumber: z.number().nullish(),
    incidentUrl: z.string().nullish(),
    createdTimeUtc: z.string().nullish(),
    lastModifiedTimeUtc: z.string().nullish(),
    labels: z.array(z.object({ labelName: z.string() })).nullish(),
    additionalData: z
      .object({
        alertProductNames: z.array(z.string()).nullish(),
        tactics: z.array(z.string()).nullish(),
        alertsCount: z.number().nullish(),
      })
      .nullish(),
  }),
});

async function queryLogAnalyticsAlertCves(
  cfg: SentinelConfig,
  laToken: string,
  fetchFn: FetchLike,
): Promise<Array<{ alertId: string; alertName: string; severity: string; provider: string; cves: string[]; timeGenerated: string }>> {
  const url = `${LOG_ANALYTICS_ORIGIN}/v1/workspaces/${encodeURIComponent(cfg.workspaceId!)}/query`;
  const query = `SecurityAlert
| where TimeGenerated >= ago(7d)
| extend MatchedCves = extract_all(@"(CVE-\\d{4}-\\d{4,7})", strcat(AlertName, " ", Description, " ", ExtendedProperties))
| where array_length(MatchedCves) > 0
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| project SystemAlertId, AlertName, AlertSeverity, ProviderName, MatchedCves, TimeGenerated
| take 100`;

  const res = await fetchFn(url, {
    method: 'POST',
    headers: { Authorization: `Bearer ${laToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query, timespan: 'P7D' }),
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) return [];
  const json = (await res.json()) as { tables?: Array<{ columns?: Array<{ name?: string }>; rows?: unknown[][] }> };
  const table = json.tables?.[0];
  if (!table?.columns || !Array.isArray(table.rows)) return [];
  const colIdx = new Map(table.columns.map((c, idx) => [c.name ?? '', idx]));
  const out: Array<{ alertId: string; alertName: string; severity: string; provider: string; cves: string[]; timeGenerated: string }> = [];

  for (const row of table.rows) {
    const alertId = String(row[colIdx.get('SystemAlertId') ?? 0] ?? '');
    const alertName = String(row[colIdx.get('AlertName') ?? 1] ?? '');
    const severity = String(row[colIdx.get('AlertSeverity') ?? 2] ?? 'Medium');
    const provider = String(row[colIdx.get('ProviderName') ?? 3] ?? 'Microsoft Sentinel');
    const rawCves = row[colIdx.get('MatchedCves') ?? 4];
    const timeGenerated = String(row[colIdx.get('TimeGenerated') ?? 5] ?? new Date().toISOString());
    const cves = extractCveIds(Array.isArray(rawCves) ? rawCves.join(' ') : String(rawCves ?? ''), alertName);
    if (alertId && cves.length > 0) out.push({ alertId, alertName, severity, provider, cves, timeGenerated });
  }
  return out;
}

function makeSentinelIncident(
  fields: Pick<LiveIncident, 'id' | 'slug' | 'title' | 'status' | 'severity' | 'product' | 'cveIds' | 'tags' | 'stacks' | 'summary' | 'url' | 'startedAt' | 'updatedAt'>,
): LiveIncident {
  return {
    ...fields,
    source: 'sentinel',
    category: 'siem-incident',
    patchStatus: null,
    affectedVersions: [],
    fixedVersions: [],
  };
}

export async function syncSentinel(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string; details?: Record<string, number> }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const cfg = readSentinelConfig();
  if (!isSentinelConfigured()) {
    return {
      status: 'not_configured',
      synced: 0,
      message:
        'Configure SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE_NAME (or SENTINEL_WORKSPACE_ID) with Entra ID credentials (SENTINEL_TENANT_ID/CLIENT_ID/CLIENT_SECRET or AZURE_*).',
    };
  }

  let incidentsSynced = 0;
  let kqlAlertsSynced = 0;
  const errors: string[] = [];

  if (cfg.subscriptionId && cfg.resourceGroup && cfg.workspaceName) {
    try {
      const armToken = await getSentinelToken(cfg, ARM_SCOPE, fetchFn);
      if (!armToken) {
        errors.push('Failed to acquire Entra ID ARM token for Microsoft Sentinel');
      } else {
        const basePath =
          `/subscriptions/${encodeURIComponent(cfg.subscriptionId)}` +
          `/resourceGroups/${encodeURIComponent(cfg.resourceGroup)}` +
          `/providers/Microsoft.OperationalInsights/workspaces/${encodeURIComponent(cfg.workspaceName)}` +
          `/providers/Microsoft.SecurityInsights/incidents?api-version=${SENTINEL_ARM_API_VERSION}&$top=100&$orderby=properties/createdTimeUtc%20desc`;
        const incidents = await collectODataPages({
          initialPath: basePath,
          origin: ARM_ORIGIN,
          nextLinkKey: 'nextLink',
          schema: sentinelIncidentSchema,
          headers: { Authorization: `Bearer ${armToken}`, Accept: 'application/json' },
          fetchFn,
          label: 'Sentinel Incidents API',
        });
        store.transaction(() => {
          for (const inc of incidents) {
            const p = inc.properties;
            const title = p.title?.trim() || `Sentinel Incident #${p.incidentNumber ?? inc.name}`;
            const description = p.description?.trim() || title;
            const labels = (p.labels ?? []).map((l) => l.labelName).filter(Boolean);
            const products = (p.additionalData?.alertProductNames ?? []).filter(Boolean);
            const tactics = (p.additionalData?.tactics ?? []).filter(Boolean);
            store.upsertIncident(
              makeSentinelIncident({
                id: `sentinel:${inc.name}`,
                slug: `sentinel-${p.incidentNumber ?? inc.name}`,
                title,
                status: (p.status ?? 'Active').toLowerCase() === 'closed' ? 'closed' : 'live',
                severity: mapSentinelSeverity(p.severity),
                product: products[0] ?? 'Microsoft Sentinel',
                cveIds: extractCveIds(title, description, ...labels),
                tags: Array.from(new Set(['sentinel', 'microsoft', ...tactics.map((t) => t.toLowerCase()), ...labels.map((l) => l.toLowerCase())])),
                stacks: products,
                summary: description.slice(0, 800),
                url: p.incidentUrl ?? `https://portal.azure.com/#blade/Microsoft_Azure_Security_Insights/MainMenuBlade/0/id/${encodeURIComponent(inc.id ?? inc.name)}`,
                startedAt: p.createdTimeUtc ?? null,
                updatedAt: p.lastModifiedTimeUtc ?? p.createdTimeUtc ?? new Date().toISOString(),
              }),
            );
            incidentsSynced += 1;
          }
        });
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }

  if (cfg.workspaceId) {
    try {
      const laToken = await getSentinelToken(cfg, LOG_ANALYTICS_SCOPE, fetchFn);
      if (laToken) {
        const alerts = await queryLogAnalyticsAlertCves(cfg, laToken, fetchFn);
        store.transaction(() => {
          for (const alert of alerts) {
            store.upsertIncident(
              makeSentinelIncident({
                id: `sentinel:alert:${alert.alertId}`,
                slug: `sentinel-alert-${alert.alertId.slice(0, 24)}`,
                title: alert.alertName,
                status: 'live',
                severity: mapSentinelSeverity(alert.severity),
                product: alert.provider,
                cveIds: alert.cves,
                tags: ['sentinel', 'security-alert', 'kql'],
                stacks: [alert.provider],
                summary: `Microsoft Sentinel SecurityAlert (${alert.provider}) referencing ${alert.cves.join(', ')}.`,
                url: 'https://portal.azure.com/#view/Microsoft_Azure_Security_Insights',
                startedAt: alert.timeGenerated,
                updatedAt: alert.timeGenerated,
              }),
            );
            kqlAlertsSynced += 1;
          }
        });
      }
    } catch (err) {
      errors.push(`Log Analytics query failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const totalSynced = incidentsSynced + kqlAlertsSynced;
  if (errors.length > 0 && totalSynced === 0) {
    return { status: 'error', synced: 0, message: errors.join('; '), details: { incidentsSynced, kqlAlertsSynced } };
  }
  return {
    status: errors.length > 0 ? 'partial' : 'success',
    synced: totalSynced,
    message: `Synced ${incidentsSynced} Microsoft Sentinel incident(s) and ${kqlAlertsSynced} KQL SecurityAlert CVE match(es)${errors.length ? ` (${errors.join('; ')})` : ''}.`,
    details: { incidentsSynced, kqlAlertsSynced },
  };
}

export async function pushSentinelLogs(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; streamName?: string } = {},
): Promise<{ ok: boolean; recordsSent: number; chunks: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const cfg = readSentinelConfig();
  if (!cfg.dceEndpoint || !cfg.dcrImmutableId) {
    return {
      ok: false,
      recordsSent: 0,
      chunks: 0,
      message: 'Configure SENTINEL_DCE_ENDPOINT and SENTINEL_DCR_IMMUTABLE_ID to push via Logs Ingestion API.',
    };
  }

  const dceUrl = validateDceOrigin(cfg.dceEndpoint);
  const token = await getSentinelToken(cfg, MONITOR_SCOPE, fetchFn);
  if (!token) {
    return { ok: false, recordsSent: 0, chunks: 0, message: `Failed to acquire Entra ID token for ${MONITOR_SCOPE}` };
  }

  const records = buildSentinelLogsPayload(store);
  if (records.length === 0) {
    return { ok: true, recordsSent: 0, chunks: 0, message: 'No estate findings to ingest into Microsoft Sentinel.' };
  }

  const chunks: SentinelFindingRecord[][] = [];
  let current: SentinelFindingRecord[] = [];
  let currentBytes = 2;
  for (const rec of records) {
    const recBytes = Buffer.byteLength(JSON.stringify(rec), 'utf8') + 1;
    if (current.length > 0 && currentBytes + recBytes > MAX_DCR_CHUNK_BYTES) {
      chunks.push(current);
      current = [];
      currentBytes = 2;
    }
    current.push(rec);
    currentBytes += recBytes;
  }
  if (current.length > 0) chunks.push(current);

  const stream = opts.streamName ?? cfg.dcrStreamName;
  const endpoint = `${dceUrl.origin}/dataCollectionRules/${encodeURIComponent(cfg.dcrImmutableId)}/streams/${encodeURIComponent(stream)}?api-version=${LOGS_INGESTION_API_VERSION}`;

  let sent = 0;
  for (const batch of chunks) {
    const err = await sentinelSend(
      fetchFn,
      endpoint,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
        body: gzipSync(Buffer.from(JSON.stringify(batch), 'utf8')),
      },
      'Logs Ingestion API',
    );
    if (err) return { ok: false, recordsSent: sent, chunks: chunks.length, message: err };
    sent += batch.length;
  }

  return {
    ok: true,
    recordsSent: sent,
    chunks: chunks.length,
    message: `Ingested ${sent} Ironbark finding(s) into Microsoft Sentinel stream ${stream} (${chunks.length} gzip chunk(s)).`,
  };
}

async function pushSentinelWatchlist(
  store: IronbarkStore,
  cfg: SentinelConfig,
  opts: { fetchFn: FetchLike; watchlistAlias?: string },
): Promise<{ ok: boolean; rowCount: number; alias: string; message: string }> {
  const alias = opts.watchlistAlias ?? cfg.watchlistAlias;
  if (!cfg.subscriptionId || !cfg.resourceGroup || !cfg.workspaceName) {
    return {
      ok: false,
      rowCount: 0,
      alias,
      message: 'Configure SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, and SENTINEL_WORKSPACE_NAME to sync Watchlists.',
    };
  }
  const token = await getSentinelToken(cfg, ARM_SCOPE, opts.fetchFn);
  if (!token) {
    return { ok: false, rowCount: 0, alias, message: 'Failed to acquire Entra ID ARM token for Sentinel Watchlist API.' };
  }

  const { csv, rowCount, itemsSearchKey } = buildSentinelWatchlistCsv(store);
  const url =
    `${ARM_ORIGIN}/subscriptions/${encodeURIComponent(cfg.subscriptionId)}` +
    `/resourceGroups/${encodeURIComponent(cfg.resourceGroup)}` +
    `/providers/Microsoft.OperationalInsights/workspaces/${encodeURIComponent(cfg.workspaceName)}` +
    `/providers/Microsoft.SecurityInsights/watchlists/${encodeURIComponent(alias)}?api-version=${SENTINEL_ARM_API_VERSION}`;

  const err = await sentinelSend(
    opts.fetchFn,
    url,
    {
      method: 'PUT',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        properties: {
          displayName: 'Ironbark Estate Vulnerabilities',
          description: 'Correlated SBOM CVEs, CISA KEV flags, MSRC KB fixes, and estate blast radius managed by Ironbark.',
          provider: 'Ironbark',
          source: 'Local file',
          sourceType: 'Local file',
          contentType: 'text/csv',
          itemsSearchKey,
          numberOfLinesToSkip: 0,
          rawContent: csv,
        },
      }),
    },
    'Sentinel Watchlist API',
  );
  if (err) return { ok: false, rowCount: 0, alias, message: err };
  return { ok: true, rowCount, alias, message: `Updated Microsoft Sentinel Watchlist '${alias}' with ${rowCount} estate CVE row(s).` };
}

export async function pushToSentinel(
  store: IronbarkStore,
  opts: {
    target?: 'logs' | 'watchlist' | 'all';
    watchlistAlias?: string;
    streamName?: string;
    fetchFn?: FetchLike;
  } = {},
): Promise<{ ok: boolean; target: string; results: Record<string, unknown>; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const target = opts.target ?? 'all';
  const cfg = readSentinelConfig();
  const results: Record<string, unknown> = {};
  const messages: string[] = [];
  let anyOk = false;
  let allOk = true;

  const record = (key: string, res: { ok: boolean; message: string }) => {
    results[key] = res;
    messages.push(res.message);
    if (res.ok) anyOk = true;
    else allOk = false;
  };

  if (target === 'logs' || (target === 'all' && cfg.dceEndpoint && cfg.dcrImmutableId)) {
    record('logs', await pushSentinelLogs(store, { fetchFn, streamName: opts.streamName }));
  }
  if (target === 'watchlist' || (target === 'all' && cfg.subscriptionId && cfg.resourceGroup && cfg.workspaceName)) {
    record('watchlist', await pushSentinelWatchlist(store, cfg, { fetchFn, watchlistAlias: opts.watchlistAlias }));
  }

  if (Object.keys(results).length === 0) {
    return {
      ok: false,
      target,
      results,
      message:
        'No Microsoft Sentinel push target is configured. Set SENTINEL_DCE_ENDPOINT + SENTINEL_DCR_IMMUTABLE_ID (logs) or SENTINEL_SUBSCRIPTION_ID + SENTINEL_RESOURCE_GROUP + SENTINEL_WORKSPACE_NAME (watchlist).',
    };
  }

  return { ok: allOk && anyOk, target, results, message: messages.join(' | ') };
}
