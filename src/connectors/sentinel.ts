import crypto from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { z } from 'zod';
import { normalizeSeverityLabel } from '../cve/risk.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import type { CorrelatedCve, LiveIncident, Severity } from '../types.js';

const ARM_ORIGIN = 'https://management.azure.com';
const LOG_ANALYTICS_ORIGIN = 'https://api.loganalytics.azure.com';
const SENTINEL_TI_ORIGIN = 'https://api.ti.sentinel.azure.com';
const SENTINEL_ARM_API_VERSION = '2024-09-01';
const LOGS_INGESTION_API_VERSION = '2023-01-01';
const SENTINEL_TI_API_VERSION = '2024-02-01-preview';
const MAX_SENTINEL_PAGES = 10;
const MAX_DCR_CHUNK_BYTES = 850_000;
const MAX_STIX_BATCH_SIZE = 100;
const CVE_EXTRACT_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

export interface SentinelConfig {
  tenantId: string | null;
  clientId: string | null;
  clientSecret: string | null;
  armAccessToken: string | null;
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

export function readSentinelConfig(): SentinelConfig {
  return {
    tenantId: process.env.SENTINEL_TENANT_ID?.trim() || process.env.AZURE_TENANT_ID?.trim() || null,
    clientId: process.env.SENTINEL_CLIENT_ID?.trim() || process.env.AZURE_CLIENT_ID?.trim() || null,
    clientSecret: process.env.SENTINEL_CLIENT_SECRET?.trim() || process.env.AZURE_CLIENT_SECRET?.trim() || null,
    armAccessToken: process.env.SENTINEL_ACCESS_TOKEN?.trim() || process.env.AZURE_ACCESS_TOKEN?.trim() || null,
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

export function isSentinelConfigured(cfg: SentinelConfig = readSentinelConfig()): boolean {
  const hasAuth = Boolean(cfg.armAccessToken || cfg.monitorAccessToken || cfg.logAnalyticsAccessToken || (cfg.tenantId && cfg.clientId && cfg.clientSecret));
  const hasWorkspaceArm = Boolean(cfg.subscriptionId && cfg.resourceGroup && cfg.workspaceName);
  const hasLogsDcr = Boolean(cfg.dceEndpoint && cfg.dcrImmutableId);
  const hasWorkspaceId = Boolean(cfg.workspaceId);
  return hasAuth && (hasWorkspaceArm || hasLogsDcr || hasWorkspaceId);
}

async function acquireEntraToken(
  cfg: SentinelConfig,
  scope: string,
  fetchFn: FetchLike,
): Promise<string | null> {
  if (scope === 'https://management.azure.com/.default' && cfg.armAccessToken) return cfg.armAccessToken;
  if (scope === 'https://monitor.azure.com/.default' && cfg.monitorAccessToken) return cfg.monitorAccessToken;
  if (scope === 'https://api.loganalytics.azure.com/.default' && cfg.logAnalyticsAccessToken) return cfg.logAnalyticsAccessToken;
  if (!cfg.tenantId || !cfg.clientId || !cfg.clientSecret) return null;

  const body = new URLSearchParams({
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    grant_type: 'client_credentials',
    scope,
  });

  const res = await fetchFn(
    `https://login.microsoftonline.com/${encodeURIComponent(cfg.tenantId)}/oauth2/v2.0/token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!res.ok) return null;
  const data = (await res.json()) as { access_token?: string };
  return data.access_token ?? null;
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

function deterministicUuid(seed: string): string {
  const hash = crypto.createHash('sha256').update(seed).digest('hex');
  return [
    hash.slice(0, 8),
    hash.slice(8, 12),
    `5${hash.slice(13, 16)}`,
    `${((Number.parseInt(hash.slice(16, 18), 16) & 0x3f) | 0x80).toString(16).padStart(2, '0')}${hash.slice(18, 20)}`,
    hash.slice(20, 32),
  ].join('-');
}

function csvEscape(value: string | number | boolean | null | undefined): string {
  const raw = value === null || value === undefined ? '' : String(value);
  if (/[",\r\n]/.test(raw)) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
}

function extractCvesFromText(...parts: Array<string | null | undefined>): string[] {
  const set = new Set<string>();
  for (const part of parts) {
    if (!part) continue;
    for (const match of part.match(CVE_EXTRACT_RE) ?? []) {
      set.add(match.toUpperCase());
    }
  }
  return Array.from(set);
}

function mapSentinelSeverity(raw: string | null | undefined): Severity {
  const low = (raw ?? '').trim().toLowerCase();
  if (low === 'critical') return 'critical';
  if (low === 'high') return 'high';
  if (low === 'medium') return 'medium';
  if (low === 'low' || low === 'informational') return 'low';
  return normalizeSeverityLabel(raw) ?? 'medium';
}

export interface SentinelFindingRecord {
  TimeGenerated: string;
  RecordType: 'cve_exposure' | 'escalation' | 'live_incident';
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

export function buildSentinelLogsPayload(store: IronbarkStore, opts: { limit?: number } = {}): SentinelFindingRecord[] {
  const now = new Date().toISOString();
  const limit = opts.limit ?? 500;
  const cves = store.listCves({ limit });
  const records: SentinelFindingRecord[] = [];

  for (const cve of cves) {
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

export function buildSentinelWatchlistCsv(store: IronbarkStore, opts: { limit?: number } = {}): {
  csv: string;
  rowCount: number;
  itemsSearchKey: 'CveId';
} {
  const header = [
    'CveId',
    'Severity',
    'CvssScore',
    'EpssScore',
    'CisaKev',
    'MsrcExploitability',
    'MsrcKbs',
    'PwnWatchLive',
    'ConsensusStatus',
    'AffectedRepoCount',
    'AffectedAssetCount',
    'AffectedRepos',
    'AffectedAssets',
    'FixedVersions',
  ];
  const rows = buildSentinelLogsPayload(store, { limit: opts.limit ?? 500 }).filter((r) => r.RecordType === 'cve_exposure');
  const lines = [header.join(',')];
  for (const r of rows) {
    lines.push(
      [
        r.CveId,
        r.Severity,
        r.CvssScore ?? '',
        r.EpssScore ?? '',
        r.CisaKev,
        r.MsrcExploitability,
        r.MsrcKbArticles,
        r.PwnWatchLive,
        r.ConsensusStatus,
        r.AffectedRepoCount,
        r.AffectedAssetCount,
        r.AffectedRepos,
        r.AffectedAssets,
        r.FixedVersions,
      ]
        .map(csvEscape)
        .join(','),
    );
  }
  return {
    csv: `${lines.join('\r\n')}\r\n`,
    rowCount: rows.length,
    itemsSearchKey: 'CveId',
  };
}

export interface StixObject {
  type: string;
  spec_version: '2.1';
  id: string;
  created: string;
  modified: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: 'bundle';
  id: string;
  objects: StixObject[];
}

export function buildSentinelStixBundle(store: IronbarkStore, opts: { limit?: number } = {}): StixBundle {
  const now = new Date().toISOString();
  const identityId = `identity--${deterministicUuid('ironbark:identity')}`;
  const objects: StixObject[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: now,
      modified: now,
      name: 'Ironbark SBOM Security Intelligence',
      identity_class: 'system',
      description: 'Multi-database SBOM & CVE correlation engine (MSRC, cve.now, pwn.watch, OSV, GHSA, NVD, MITRE, KEV, EPSS, SecurityContext).',
    },
  ];

  const cves: CorrelatedCve[] = store.listCves({ limit: opts.limit ?? 200 });
  const seenObjectIds = new Set<string>([identityId]);

  for (const cve of cves) {
    const blast = store.getEstateBlastRadius(cve.cveId);
    const hasEstate = blast.repositories.length > 0 || blast.assets.length > 0;
    const isHighSignal = cve.cisaKev || cve.pwnWatchIncidents.some((p) => p.status === 'live') || cve.severity === 'critical';
    if (!hasEstate && !isHighSignal) continue;

    const vulnId = `vulnerability--${deterministicUuid(`ironbark:vuln:${cve.cveId}`)}`;
    if (!seenObjectIds.has(vulnId)) {
      seenObjectIds.add(vulnId);
      const extRefs: Array<{ source_name: string; external_id?: string; url?: string }> = [
        { source_name: 'cve', external_id: cve.cveId, url: `https://nvd.nist.gov/vuln/detail/${cve.cveId}` },
      ];
      if (cve.msrcKbArticles.length > 0 || cve.msrcSeverity) {
        extRefs.push({
          source_name: 'msrc',
          external_id: cve.msrcKbArticles[0] ?? cve.cveId,
          url: `https://msrc.microsoft.com/update-guide/vulnerability/${cve.cveId}`,
        });
      }
      objects.push({
        type: 'vulnerability',
        spec_version: '2.1',
        id: vulnId,
        created: cve.publishedAt ?? now,
        modified: cve.modifiedAt ?? now,
        created_by_ref: identityId,
        name: cve.cveId,
        description: `${cve.title} (severity=${cve.severity}, kev=${cve.cisaKev}, repos=${blast.repositories.length}, assets=${blast.assets.length})`,
        labels: [
          `severity:${cve.severity}`,
          ...(cve.cisaKev ? ['cisa-kev'] : []),
          ...(cve.pwnWatchIncidents.length > 0 ? ['pwn-watch-live'] : []),
          ...(hasEstate ? ['in-estate'] : []),
        ],
        external_references: extRefs,
      });
    }

    // Create software indicators for exposed estate packages so Sentinel TI correlates directly
    const affectedPackages = Array.from(
      new Map(
        [
          ...blast.repositories.map((r) => ({ platform: r.platform, name: r.packageName, version: r.version })),
          ...blast.assets.map((a) => ({ platform: a.platform, name: a.packageName, version: a.version })),
        ].map((p) => [`${p.name}@${p.version}`, p]),
      ).values(),
    );

    for (const pkg of affectedPackages.slice(0, 10)) {
      const safeName = pkg.name.replace(/'/g, "\\'");
      const safeVer = pkg.version.replace(/'/g, "\\'");
      const indId = `indicator--${deterministicUuid(`ironbark:ind:${cve.cveId}:${pkg.name}:${pkg.version}`)}`;
      if (seenObjectIds.has(indId)) continue;
      seenObjectIds.add(indId);
      const confidence = cve.cisaKev ? 95 : cve.severity === 'critical' ? 85 : 70;
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: indId,
        created: now,
        modified: now,
        created_by_ref: identityId,
        name: `${cve.cveId}: ${pkg.name}@${pkg.version}`,
        description: `Exposed SBOM component ${pkg.name}@${pkg.version} affected by ${cve.cveId} (${cve.severity.toUpperCase()}${cve.cisaKev ? ', CISA KEV' : ''}).`,
        indicator_types: [cve.cisaKev ? 'malicious-activity' : 'anomalous-activity'],
        pattern: `[software:name = '${safeName}' AND software:version = '${safeVer}']`,
        pattern_type: 'stix',
        pattern_version: '2.1',
        valid_from: now,
        confidence,
        labels: ['ironbark', 'sbom-vulnerability', cve.cveId, ...(cve.cisaKev ? ['cisa-kev'] : [])],
      });

      const relId = `relationship--${deterministicUuid(`ironbark:rel:${indId}:${vulnId}`)}`;
      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: relId,
        created: now,
        modified: now,
        created_by_ref: identityId,
        relationship_type: 'indicates',
        source_ref: indId,
        target_ref: vulnId,
      });
    }
  }

  return {
    type: 'bundle',
    id: `bundle--${deterministicUuid(`ironbark:bundle:${now.slice(0, 13)}:${objects.length}`)}`,
    objects,
  };
}

export function generateSentinelKqlQueries(store: IronbarkStore, opts: { watchlistAlias?: string; tableName?: string } = {}): Array<{
  id: string;
  name: string;
  tactic: string;
  description: string;
  kql: string;
}> {
  const watchlistAlias = opts.watchlistAlias ?? readSentinelConfig().watchlistAlias;
  const tableName = opts.tableName ?? 'IronbarkFindings_CL';
  const topCves = store
    .listCves({ limit: 15 })
    .filter((c) => c.cisaKev || c.severity === 'critical' || c.severity === 'high')
    .map((c) => c.cveId);
  const cveListLiteral =
    topCves.length > 0 ? topCves.map((c) => `'${c}'`).join(', ') : "'CVE-2024-43485', 'CVE-2024-35255'";

  return [
    {
      id: 'ironbark-kev-alert-correlation',
      name: 'Correlate Sentinel SecurityAlerts with Ironbark Estate KEV Watchlist',
      tactic: 'InitialAccess',
      description: 'Joins live Microsoft Sentinel SecurityAlert rows against the Ironbark Estate Watchlist to highlight alerts touching confirmed vulnerable SBOM CVEs.',
      kql: `let EstateCves = _GetWatchlist('${watchlistAlias}')
| where CisaKev =~ "true" or Severity in ("critical", "high")
| project CveId = toupper(CveId), Severity, MsrcKbs, AffectedRepos, AffectedAssets, FixedVersions;
SecurityAlert
| where TimeGenerated >= ago(24h)
| extend ExtractedCves = extract_all(@"(CVE-\\d{4}-\\d{4,7})", strcat(AlertName, " ", Description, " ", ExtendedProperties))
| mv-expand CveId = ExtractedCves to typeof(string)
| extend CveId = toupper(CveId)
| join kind=inner EstateCves on CveId
| project TimeGenerated, AlertName, AlertSeverity, ProviderName, CveId, EstateSeverity = Severity, MsrcKbs, AffectedRepos, AffectedAssets, FixedVersions, Entities`,
    },
    {
      id: 'ironbark-mdvm-estate-drift',
      name: 'Join Defender Vulnerability Management with Ironbark Custom Table',
      tactic: 'Execution',
      description: 'Cross-references DeviceTvmSoftwareVulnerabilities with IronbarkFindings_CL to surface endpoints running KEV or live pwn.watch CVEs.',
      kql: `let IronbarkIntel = ${tableName}
| where TimeGenerated >= ago(7d) and RecordType == "cve_exposure"
| summarize arg_max(TimeGenerated, *) by CveId
| where CisaKev == true or PwnWatchLive == true or Severity == "critical";
DeviceTvmSoftwareVulnerabilities
| extend CveId = toupper(CveId)
| join kind=inner IronbarkIntel on CveId
| summarize DeviceCount = dcount(DeviceId), Devices = make_set(DeviceName, 25) by CveId, Severity, CisaKev, PwnWatchLive, MsrcKbArticles, FixedVersions
| order by CisaKev desc, DeviceCount desc`,
    },
    {
      id: 'ironbark-incident-entity-enrichment',
      name: 'Active SecurityIncident Entity Extraction for Estate CVEs',
      tactic: 'Impact',
      description: 'Uses the official SecurityIncident -> SecurityAlert AlertIds join pattern to extract affected hosts, IPs, and accounts for incidents matching top estate CVEs.',
      kql: `let TargetCves = dynamic([${cveListLiteral}]);
SecurityIncident
| where TimeGenerated >= ago(7d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status in ("New", "Active")
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (
    SecurityAlert
    | where TimeGenerated >= ago(7d)
    | extend MatchedCves = extract_all(@"(CVE-\\d{4}-\\d{4,7})", strcat(AlertName, " ", Description, " ", ExtendedProperties))
    | mv-expand CveId = MatchedCves to typeof(string)
    | extend CveId = toupper(CveId)
    | where CveId in (TargetCves)
    | project SystemAlertId, AlertName, CveId, Entities
) on $left.AlertId == $right.SystemAlertId
| project TimeGenerated, IncidentNumber, Title, Severity, Status, CveId, AlertName, Entities`,
    },
    {
      id: 'ironbark-supply-chain-escalation',
      name: 'Supply-Chain Malicious Package or Live pwn.watch Escalation Hunt',
      tactic: 'InitialAccess',
      description: 'Hunts for newly ingested Ironbark supply-chain escalations (MAL-* packages, CISA KEV additions, MSRC Exploitation Detected, pwn.watch live incidents) affecting repositories or Defender assets.',
      kql: `${tableName}
| where TimeGenerated >= ago(24h)
| where CisaKev == true or PwnWatchLive == true or MsrcExploitability has "Detected" or CveId startswith "MAL-"
| project TimeGenerated, RecordType, CveId, Title, Severity, CvssScore, EpssScore, CisaKev, PwnWatchLive, MsrcExploitability, AffectedRepoCount, AffectedAssetCount, AffectedRepos, AffectedAssets, FixedVersions
| order by CisaKev desc, PwnWatchLive desc, AffectedAssetCount desc`,
    },
  ];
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

async function fetchSentinelIncidents(
  cfg: SentinelConfig,
  armToken: string,
  fetchFn: FetchLike,
): Promise<Array<z.infer<typeof sentinelIncidentSchema>>> {
  const pageSchema = z.object({
    value: z.array(sentinelIncidentSchema),
    nextLink: z.string().nullish(),
  });
  const basePath =
    `/subscriptions/${encodeURIComponent(cfg.subscriptionId!)}` +
    `/resourceGroups/${encodeURIComponent(cfg.resourceGroup!)}` +
    `/providers/Microsoft.OperationalInsights/workspaces/${encodeURIComponent(cfg.workspaceName!)}` +
    `/providers/Microsoft.SecurityInsights/incidents?api-version=${SENTINEL_ARM_API_VERSION}&$top=100&$orderby=properties/createdTimeUtc%20desc`;

  const headers = { Authorization: `Bearer ${armToken}`, Accept: 'application/json' };
  const rows: Array<z.infer<typeof sentinelIncidentSchema>> = [];
  const seen = new Set<string>();
  let url: URL | null = new URL(basePath, ARM_ORIGIN);
  let pages = 0;

  while (url && pages < MAX_SENTINEL_PAGES) {
    if (url.origin !== ARM_ORIGIN || seen.has(url.href)) {
      throw new Error('Invalid Microsoft Sentinel continuation link');
    }
    seen.add(url.href);
    pages += 1;
    const res = await fetchFn(url.href, { headers, redirect: 'error', signal: AbortSignal.timeout(12000) });
    if (!res.ok) throw new Error(`Sentinel Incidents API returned HTTP ${res.status}`);
    const parsed = pageSchema.safeParse(await res.json());
    if (!parsed.success) throw new Error('Unexpected Microsoft Sentinel Incidents response schema');
    rows.push(...parsed.data.value);
    url = parsed.data.nextLink ? new URL(parsed.data.nextLink, url) : null;
  }

  return rows;
}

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
    headers: {
      Authorization: `Bearer ${laToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ query, timespan: 'P7D' }),
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) return [];
  const json = (await res.json()) as {
    tables?: Array<{ columns?: Array<{ name?: string }>; rows?: unknown[][] }>;
  };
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
    const cveText = Array.isArray(rawCves) ? rawCves.join(' ') : String(rawCves ?? '');
    const cves = extractCvesFromText(cveText, alertName);
    if (alertId && cves.length > 0) {
      out.push({ alertId, alertName, severity, provider, cves, timeGenerated });
    }
  }
  return out;
}

export async function syncSentinel(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; config?: SentinelConfig } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string; details?: Record<string, number> }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const cfg = opts.config ?? readSentinelConfig();
  if (!isSentinelConfigured(cfg)) {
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

  // 1. Pull Microsoft Sentinel Incidents via ARM Microsoft.SecurityInsights/incidents
  if (cfg.subscriptionId && cfg.resourceGroup && cfg.workspaceName) {
    try {
      const armToken = await acquireEntraToken(cfg, 'https://management.azure.com/.default', fetchFn);
      if (!armToken) {
        errors.push('Failed to acquire Entra ID ARM token for Microsoft Sentinel');
      } else {
        const incidents = await fetchSentinelIncidents(cfg, armToken, fetchFn);
        for (const inc of incidents) {
          const p = inc.properties;
          const title = p.title?.trim() || `Sentinel Incident #${p.incidentNumber ?? inc.name}`;
          const description = p.description?.trim() || title;
          const labels = (p.labels ?? []).map((l) => l.labelName).filter(Boolean);
          const products = (p.additionalData?.alertProductNames ?? []).filter(Boolean);
          const tactics = (p.additionalData?.tactics ?? []).filter(Boolean);
          const cveIds = extractCvesFromText(title, description, ...labels);
          const status = (p.status ?? 'Active').toLowerCase() === 'closed' ? 'closed' : 'live';
          const slug = `sentinel-${p.incidentNumber ?? inc.name}`;

          const record: LiveIncident = {
            id: `sentinel:${inc.name}`,
            source: 'sentinel',
            slug,
            title,
            category: 'siem-incident',
            status,
            severity: mapSentinelSeverity(p.severity),
            patchStatus: null,
            product: products[0] ?? 'Microsoft Sentinel',
            cveIds,
            tags: Array.from(new Set(['sentinel', 'microsoft', ...tactics.map((t) => t.toLowerCase()), ...labels.map((l) => l.toLowerCase())])),
            stacks: products,
            affectedVersions: [],
            fixedVersions: [],
            summary: description.slice(0, 800),
            url: p.incidentUrl ?? `https://portal.azure.com/#blade/Microsoft_Azure_Security_Insights/MainMenuBlade/0/id/${encodeURIComponent(inc.id ?? inc.name)}`,
            startedAt: p.createdTimeUtc ?? null,
            updatedAt: p.lastModifiedTimeUtc ?? p.createdTimeUtc ?? new Date().toISOString(),
          };
          store.upsertIncident(record);
          incidentsSynced += 1;
        }
      }
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }

  // 2. Pull CVE-bearing SecurityAlert rows via Log Analytics KQL Query API (if workspaceId is set)
  if (cfg.workspaceId) {
    try {
      const laToken = await acquireEntraToken(cfg, 'https://api.loganalytics.azure.com/.default', fetchFn);
      if (laToken) {
        const alerts = await queryLogAnalyticsAlertCves(cfg, laToken, fetchFn);
        for (const alert of alerts) {
          const record: LiveIncident = {
            id: `sentinel:alert:${alert.alertId}`,
            source: 'sentinel',
            slug: `sentinel-alert-${alert.alertId.slice(0, 24)}`,
            title: alert.alertName,
            category: 'siem-incident',
            status: 'live',
            severity: mapSentinelSeverity(alert.severity),
            patchStatus: null,
            product: alert.provider,
            cveIds: alert.cves,
            tags: ['sentinel', 'security-alert', 'kql'],
            stacks: [alert.provider],
            affectedVersions: [],
            fixedVersions: [],
            summary: `Microsoft Sentinel SecurityAlert (${alert.provider}) referencing ${alert.cves.join(', ')}.`,
            url: `https://portal.azure.com/#view/Microsoft_Azure_Security_Insights`,
            startedAt: alert.timeGenerated,
            updatedAt: alert.timeGenerated,
          };
          store.upsertIncident(record);
          kqlAlertsSynced += 1;
        }
      }
    } catch (err) {
      errors.push(`Log Analytics query failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const totalSynced = incidentsSynced + kqlAlertsSynced;
  if (errors.length > 0 && totalSynced === 0) {
    return {
      status: 'error',
      synced: 0,
      message: errors.join('; '),
      details: { incidentsSynced, kqlAlertsSynced },
    };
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
  opts: { fetchFn?: FetchLike; config?: SentinelConfig; streamName?: string } = {},
): Promise<{ ok: boolean; recordsSent: number; chunks: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const cfg = opts.config ?? readSentinelConfig();
  if (!cfg.dceEndpoint || !cfg.dcrImmutableId) {
    return {
      ok: false,
      recordsSent: 0,
      chunks: 0,
      message: 'Configure SENTINEL_DCE_ENDPOINT and SENTINEL_DCR_IMMUTABLE_ID to push via Logs Ingestion API.',
    };
  }

  const dceUrl = validateDceOrigin(cfg.dceEndpoint);
  const token = await acquireEntraToken(cfg, 'https://monitor.azure.com/.default', fetchFn);
  if (!token) {
    return { ok: false, recordsSent: 0, chunks: 0, message: 'Failed to acquire Entra ID token for https://monitor.azure.com/.default' };
  }

  const records = buildSentinelLogsPayload(store);
  if (records.length === 0) {
    return { ok: true, recordsSent: 0, chunks: 0, message: 'No estate findings to ingest into Microsoft Sentinel.' };
  }

  // Partition into chunks strictly below Azure Monitor's 1 MB payload limit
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
  for (const chunk of chunks) {
    const compressed = gzipSync(Buffer.from(JSON.stringify(chunk), 'utf8'));
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        'Content-Encoding': 'gzip',
      },
      body: compressed,
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      return {
        ok: false,
        recordsSent: sent,
        chunks: chunks.length,
        message: `Logs Ingestion API returned HTTP ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ''}`,
      };
    }
    sent += chunk.length;
  }

  return {
    ok: true,
    recordsSent: sent,
    chunks: chunks.length,
    message: `Ingested ${sent} Ironbark finding(s) into Microsoft Sentinel stream ${stream} (${chunks.length} gzip chunk(s)).`,
  };
}

export async function pushSentinelWatchlist(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; config?: SentinelConfig; watchlistAlias?: string } = {},
): Promise<{ ok: boolean; rowCount: number; alias: string; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const cfg = opts.config ?? readSentinelConfig();
  const alias = opts.watchlistAlias ?? cfg.watchlistAlias;

  if (!cfg.subscriptionId || !cfg.resourceGroup || !cfg.workspaceName) {
    return {
      ok: false,
      rowCount: 0,
      alias,
      message: 'Configure SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, and SENTINEL_WORKSPACE_NAME to sync Watchlists.',
    };
  }

  const token = await acquireEntraToken(cfg, 'https://management.azure.com/.default', fetchFn);
  if (!token) {
    return { ok: false, rowCount: 0, alias, message: 'Failed to acquire Entra ID ARM token for Sentinel Watchlist API.' };
  }

  const { csv, rowCount, itemsSearchKey } = buildSentinelWatchlistCsv(store);
  const url =
    `${ARM_ORIGIN}/subscriptions/${encodeURIComponent(cfg.subscriptionId)}` +
    `/resourceGroups/${encodeURIComponent(cfg.resourceGroup)}` +
    `/providers/Microsoft.OperationalInsights/workspaces/${encodeURIComponent(cfg.workspaceName)}` +
    `/providers/Microsoft.SecurityInsights/watchlists/${encodeURIComponent(alias)}?api-version=${SENTINEL_ARM_API_VERSION}`;

  const res = await fetchFn(url, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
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
    signal: AbortSignal.timeout(15000),
  });

  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    return {
      ok: false,
      rowCount: 0,
      alias,
      message: `Sentinel Watchlist API returned HTTP ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ''}`,
    };
  }

  return {
    ok: true,
    rowCount,
    alias,
    message: `Updated Microsoft Sentinel Watchlist '${alias}' with ${rowCount} estate CVE row(s).`,
  };
}

export async function pushSentinelThreatIntel(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; config?: SentinelConfig } = {},
): Promise<{ ok: boolean; objectsUploaded: number; batches: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const cfg = opts.config ?? readSentinelConfig();
  if (!cfg.workspaceId) {
    return {
      ok: false,
      objectsUploaded: 0,
      batches: 0,
      message: 'Configure SENTINEL_WORKSPACE_ID (Log Analytics Workspace GUID) to upload STIX 2.1 Threat Intelligence.',
    };
  }

  const token = await acquireEntraToken(cfg, 'https://management.azure.com/.default', fetchFn);
  if (!token) {
    return { ok: false, objectsUploaded: 0, batches: 0, message: 'Failed to acquire Entra ID ARM token for Sentinel TI Upload API.' };
  }

  const bundle = buildSentinelStixBundle(store);
  if (bundle.objects.length === 0) {
    return { ok: true, objectsUploaded: 0, batches: 0, message: 'No STIX 2.1 objects to upload.' };
  }

  const url = `${SENTINEL_TI_ORIGIN}/workspaces/${encodeURIComponent(cfg.workspaceId)}/threat-intelligence-stix-objects:upload?api-version=${SENTINEL_TI_API_VERSION}`;
  let uploaded = 0;
  let batches = 0;

  for (let i = 0; i < bundle.objects.length; i += MAX_STIX_BATCH_SIZE) {
    const batch = bundle.objects.slice(i, i + MAX_STIX_BATCH_SIZE);
    batches += 1;
    const res = await fetchFn(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ sourcesystem: 'Ironbark', stixobjects: batch }),
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      return {
        ok: false,
        objectsUploaded: uploaded,
        batches,
        message: `Sentinel TI Upload API returned HTTP ${res.status}${detail ? `: ${detail.slice(0, 200)}` : ''}`,
      };
    }
    uploaded += batch.length;
  }

  return {
    ok: true,
    objectsUploaded: uploaded,
    batches,
    message: `Uploaded ${uploaded} STIX 2.1 object(s) to Microsoft Sentinel Threat Intelligence (${batches} batch(es)).`,
  };
}

export async function pushToSentinel(
  store: IronbarkStore,
  opts: {
    target?: 'logs' | 'watchlist' | 'ti' | 'all';
    watchlistAlias?: string;
    streamName?: string;
    fetchFn?: FetchLike;
    config?: SentinelConfig;
  } = {},
): Promise<{
  ok: boolean;
  target: string;
  results: Record<string, unknown>;
  message: string;
}> {
  const target = opts.target ?? 'all';
  const cfg = opts.config ?? readSentinelConfig();
  const results: Record<string, unknown> = {};
  const messages: string[] = [];
  let anyOk = false;
  let allOk = true;

  if (target === 'logs' || (target === 'all' && cfg.dceEndpoint && cfg.dcrImmutableId)) {
    const res = await pushSentinelLogs(store, { fetchFn: opts.fetchFn, config: cfg, streamName: opts.streamName });
    results.logs = res;
    messages.push(res.message);
    if (res.ok) anyOk = true;
    else allOk = false;
  }

  if (target === 'watchlist' || (target === 'all' && cfg.subscriptionId && cfg.resourceGroup && cfg.workspaceName)) {
    const res = await pushSentinelWatchlist(store, { fetchFn: opts.fetchFn, config: cfg, watchlistAlias: opts.watchlistAlias });
    results.watchlist = res;
    messages.push(res.message);
    if (res.ok) anyOk = true;
    else allOk = false;
  }

  if (target === 'ti' || (target === 'all' && cfg.workspaceId)) {
    const res = await pushSentinelThreatIntel(store, { fetchFn: opts.fetchFn, config: cfg });
    results.ti = res;
    messages.push(res.message);
    if (res.ok) anyOk = true;
    else allOk = false;
  }

  if (Object.keys(results).length === 0) {
    return {
      ok: false,
      target,
      results,
      message:
        'No Microsoft Sentinel push target is configured. Set SENTINEL_DCE_ENDPOINT + SENTINEL_DCR_IMMUTABLE_ID (logs), SENTINEL_SUBSCRIPTION_ID + SENTINEL_RESOURCE_GROUP + SENTINEL_WORKSPACE_NAME (watchlist), or SENTINEL_WORKSPACE_ID (STIX TI).',
    };
  }

  return {
    ok: allOk && anyOk,
    target,
    results,
    message: messages.join(' | '),
  };
}
