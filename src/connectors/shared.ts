import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { buildPurl, canonicalizePackageName } from '../sbom/purl.js';
import type { NormalizedComponent, ParsedSbomInput, RepositoryRecord, RuntimeAsset, Severity } from '../types.js';

export interface EntraCredentials {
  tenantId: string | null;
  clientId: string | null;
  clientSecret: string | null;
  staticToken?: string | null;
}

function firstEnv(...names: string[]): string | null {
  for (const name of names) {
    const val = process.env[name]?.trim();
    if (val) return val;
  }
  return null;
}

export function readEntraCredentials(prefixes: string[], staticTokenEnvs: string[] = []): EntraCredentials {
  return {
    tenantId: firstEnv(...prefixes.map((p) => `${p}_TENANT_ID`)),
    clientId: firstEnv(...prefixes.map((p) => `${p}_CLIENT_ID`)),
    clientSecret: firstEnv(...prefixes.map((p) => `${p}_CLIENT_SECRET`)),
    staticToken: firstEnv(...staticTokenEnvs),
  };
}

export function hasEntraCredentials(creds: EntraCredentials): boolean {
  return Boolean(creds.staticToken || (creds.tenantId && creds.clientId && creds.clientSecret));
}

// Keyed by FetchLike so production global fetch shares cached tokens while per-test mock fetchFn stays isolated.
const tokenCacheByFetch = new WeakMap<FetchLike, Map<string, { token: string; expiresAt: number }>>();

export async function acquireEntraToken(
  creds: EntraCredentials,
  scope: string,
  fetchFn: FetchLike,
  overrideToken?: string | null,
): Promise<string | null> {
  const staticTok = overrideToken ?? creds.staticToken;
  if (staticTok) return staticTok;
  if (!creds.tenantId || !creds.clientId || !creds.clientSecret) return null;

  let cache = tokenCacheByFetch.get(fetchFn);
  if (!cache) {
    cache = new Map();
    tokenCacheByFetch.set(fetchFn, cache);
  }
  const secretHash = createHash('sha256').update(creds.clientSecret).digest('hex').slice(0, 16);
  const cacheKey = `${creds.tenantId}\0${creds.clientId}\0${secretHash}\0${scope}`;
  const cached = cache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) return cached.token;

  const body = new URLSearchParams({
    client_id: creds.clientId,
    client_secret: creds.clientSecret,
    grant_type: 'client_credentials',
    scope,
  });

  const res = await fetchFn(
    `https://login.microsoftonline.com/${encodeURIComponent(creds.tenantId)}/oauth2/v2.0/token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!res.ok) return null;
  const data = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!data.access_token) return null;
  if (typeof data.expires_in === 'number' && data.expires_in > 60) {
    cache.set(cacheKey, { token: data.access_token, expiresAt: Date.now() + (data.expires_in - 60) * 1000 });
  }
  return data.access_token;
}

export async function collectODataPages<T>(opts: {
  initialPath: string;
  origin: string;
  pathPrefix?: string;
  nextLinkKey: '@odata.nextLink' | 'nextLink';
  schema: z.ZodType<T>;
  headers: Record<string, string>;
  fetchFn: FetchLike;
  maxPages?: number;
  label: string;
}): Promise<T[]> {
  const pageSchema = z.object({
    value: z.array(opts.schema),
    [opts.nextLinkKey]: z.string().nullish(),
  });
  const rows: T[] = [];
  const seen = new Set<string>();
  const maxPages = opts.maxPages ?? 10;
  let url: URL | null = new URL(opts.initialPath, opts.origin);

  for (let page = 0; url && page < maxPages; page += 1) {
    if (
      url.origin !== opts.origin ||
      (opts.pathPrefix && !url.pathname.startsWith(opts.pathPrefix)) ||
      seen.has(url.href)
    ) {
      throw new Error(`Invalid ${opts.label} continuation link`);
    }
    seen.add(url.href);
    const res = await opts.fetchFn(url.href, {
      headers: opts.headers,
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) throw new Error(`${opts.label} returned HTTP ${res.status}`);
    const parsed = pageSchema.safeParse(await res.json());
    if (!parsed.success) throw new Error(`Incomplete ${opts.label} response`);
    rows.push(...(parsed.data.value as T[]));
    const next = parsed.data[opts.nextLinkKey] as string | null | undefined;
    url = next ? new URL(next, url) : null;
  }

  return rows;
}

export function mergeRepositoryRecord(
  existing: RepositoryRecord | null,
  patch: Pick<RepositoryRecord, 'id' | 'platform' | 'owner' | 'name' | 'fullName'> &
    Partial<Omit<RepositoryRecord, 'defenderPosture'>> & {
      defenderPosture?: Partial<RepositoryRecord['defenderPosture']>;
    },
): RepositoryRecord {
  return {
    id: patch.id,
    platform: patch.platform,
    owner: patch.owner,
    name: patch.name,
    fullName: patch.fullName,
    url: patch.url !== undefined ? patch.url : existing?.url ?? null,
    defaultBranch: patch.defaultBranch ?? existing?.defaultBranch ?? 'main',
    visibility: patch.visibility ?? existing?.visibility ?? 'private',
    primaryLanguage: patch.primaryLanguage !== undefined ? patch.primaryLanguage : existing?.primaryLanguage ?? null,
    stars: patch.stars ?? existing?.stars ?? 0,
    defenderPosture: {
      connectorConfigured: existing?.defenderPosture.connectorConfigured ?? false,
      msdoEnabled: existing?.defenderPosture.msdoEnabled ?? false,
      ghazdoEnabled: existing?.defenderPosture.ghazdoEnabled,
      devopsConnectorName: existing?.defenderPosture.devopsConnectorName ?? null,
      codeScanningAlerts: existing?.defenderPosture.codeScanningAlerts ?? 0,
      secretScanningAlerts: existing?.defenderPosture.secretScanningAlerts ?? 0,
      dependabotAlerts: existing?.defenderPosture.dependabotAlerts ?? 0,
      iacMisconfigurations: existing?.defenderPosture.iacMisconfigurations ?? 0,
      sarifTools: existing?.defenderPosture.sarifTools ?? [],
      ...patch.defenderPosture,
    },
    riskScore: patch.riskScore ?? existing?.riskScore ?? 0,
    worstSeverity: patch.worstSeverity ?? existing?.worstSeverity ?? 'none',
    cheapestAttackPath:
      patch.cheapestAttackPath !== undefined ? patch.cheapestAttackPath : existing?.cheapestAttackPath ?? null,
    latestSbomId: patch.latestSbomId !== undefined ? patch.latestSbomId : existing?.latestSbomId ?? null,
    componentCount: patch.componentCount ?? existing?.componentCount ?? 0,
    affectedComponentCount: patch.affectedComponentCount ?? existing?.affectedComponentCount ?? 0,
    kevCount: patch.kevCount ?? existing?.kevCount ?? 0,
    lastScannedAt: patch.lastScannedAt ?? new Date().toISOString(),
    syntheticDemo: patch.syntheticDemo ?? false,
  };
}

export function addDefenderComponentFinding(
  byPurl: Map<string, NormalizedComponent>,
  input: { ecosystem: string; name: string; version: string; cveIds: string[]; severity: Severity },
): void {
  const purl = buildPurl({ ecosystem: input.ecosystem, name: input.name, version: input.version });
  let comp = byPurl.get(purl);
  if (!comp) {
    comp = {
      purl,
      ecosystem: input.ecosystem,
      name: input.name,
      canonicalName: canonicalizePackageName(input.ecosystem, input.name),
      version: input.version,
      scope: 'runtime',
      relationship: 'direct',
      defenderFindings: [],
    };
    byPurl.set(purl, comp);
  }
  for (const cveId of input.cveIds) {
    comp.defenderFindings!.push({ cveId: cveId.toUpperCase(), severity: input.severity });
  }
}

export async function ingestDefenderAsset(
  store: IronbarkStore,
  asset: RuntimeAsset,
  components: NormalizedComponent[],
  toolName: string,
  opts: { live?: boolean; fetchFn: FetchLike },
): Promise<void> {
  const parsed: ParsedSbomInput = {
    format: 'defender-mdvm',
    toolName,
    documentName: asset.name,
    components,
    vexStatements: [],
    warnings: [],
  };
  await ingestSbomIntoEstate(store, parsed, {
    asset,
    sourceType: 'defender-mdvm',
    live: opts.live ?? false,
    fetchFn: opts.fetchFn,
  });
}
