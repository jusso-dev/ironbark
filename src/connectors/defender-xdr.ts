import { z } from 'zod';
import { normalizeSeverityLabel } from '../cve/risk.js';
import { ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { buildPurl, canonicalizePackageName } from '../sbom/purl.js';
import type { NormalizedComponent, ParsedSbomInput, RuntimeAsset } from '../types.js';

export function isDefenderXdrConfigured(): boolean {
  return Boolean(
    process.env.DEFENDER_ACCESS_TOKEN?.trim() ||
      (process.env.DEFENDER_TENANT_ID?.trim() &&
        process.env.DEFENDER_CLIENT_ID?.trim() &&
        process.env.DEFENDER_CLIENT_SECRET?.trim()),
  );
}

async function acquireDefenderToken(fetchFn: FetchLike): Promise<string | null> {
  if (process.env.DEFENDER_ACCESS_TOKEN?.trim()) return process.env.DEFENDER_ACCESS_TOKEN.trim();
  const tenantId = process.env.DEFENDER_TENANT_ID?.trim();
  const clientId = process.env.DEFENDER_CLIENT_ID?.trim();
  const clientSecret = process.env.DEFENDER_CLIENT_SECRET?.trim();
  if (!tenantId || !clientId || !clientSecret) return null;

  const body = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    grant_type: 'client_credentials',
    scope: 'https://api.securitycenter.microsoft.com/.default',
  });

  const res = await fetchFn(`https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) return null;
  const data = (await res.json()) as { access_token?: string };
  return data.access_token ?? null;
}

const defenderOrigin = 'https://api.securitycenter.microsoft.com';
const machineSchema = z.object({
  id: z.string().min(1), computerDnsName: z.string().nullish(),
  osPlatform: z.string().nullish(), osVersion: z.string().nullish(), exposureLevel: z.string().nullish(),
});
const findingSchema = z.object({
  machineId: z.string().min(1), cveId: z.string().min(1), severity: z.string().nullish(),
  productName: z.string().nullish(), productVersion: z.string().nullish(),
});

async function collectPages<T>(path: string, schema: z.ZodType<T>, headers: Record<string, string>, fetchFn: FetchLike): Promise<T[]> {
  const pageSchema = z.object({ value: z.array(schema), '@odata.nextLink': z.string().nullish() });
  const rows: T[] = [];
  const seen = new Set<string>();
  let url: URL | null = new URL(path, defenderOrigin);
  while (url) {
    if (url.origin !== defenderOrigin || !url.pathname.startsWith('/api/') || seen.has(url.href)) {
      throw new Error('Invalid Defender continuation');
    }
    seen.add(url.href);
    const response = await fetchFn(url.href, { headers, redirect: 'error', signal: AbortSignal.timeout(12000) });
    if (!response.ok) throw new Error(`Defender collection returned HTTP ${response.status}`);
    const page = pageSchema.safeParse(await response.json());
    if (!page.success) throw new Error('Incomplete Defender collection response');
    for (const row of page.data.value) rows.push(row);
    const next: string | null | undefined = page.data['@odata.nextLink'];
    url = next ? new URL(next, url) : null;
  }
  return rows;
}

export async function syncDefenderXdr(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; liveCveCheck?: boolean } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  if (!isDefenderXdrConfigured()) {
    return {
      status: 'not_configured',
      synced: 0,
      message: 'Configure DEFENDER_TENANT_ID, DEFENDER_CLIENT_ID, DEFENDER_CLIENT_SECRET (or DEFENDER_ACCESS_TOKEN).',
    };
  }

  let synced = 0;
  try {
    const token = await acquireDefenderToken(fetchFn);
    if (!token) return { status: 'error', synced, message: 'Defender token acquisition failed' };
    const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
    const [machines, findings] = await Promise.all([
      collectPages('/api/machines?$top=50', machineSchema, headers, fetchFn),
      collectPages('/api/vulnerabilities/machinesVulnerabilities?$top=200', findingSchema, headers, fetchFn),
    ]);
    const vulnsByMachine = new Map<string, typeof findings>();
    for (const v of findings) {
      const list = vulnsByMachine.get(v.machineId) ?? [];
      list.push(v);
      vulnsByMachine.set(v.machineId, list);
    }

    for (const m of machines) {
      const assetId = `defender-xdr:${m.id}`;
      const machineVulns = vulnsByMachine.get(m.id) ?? [];
      const byPurl = new Map<string, NormalizedComponent>();
      for (const mv of machineVulns) {
        const name = mv.productName ?? 'windows-component';
        const version = mv.productVersion ?? '0.0.0';
        const ecosystem = (m.osPlatform ?? '').toLowerCase().includes('windows') ? 'windows' : 'generic';
        const purl = buildPurl({ ecosystem, name, version });
        let component = byPurl.get(purl);
        if (!component) {
          component = { purl, ecosystem, name, canonicalName: canonicalizePackageName(ecosystem, name),
            version, scope: 'runtime', relationship: 'direct', defenderFindings: [] };
          byPurl.set(purl, component);
        }
        component.defenderFindings!.push({ cveId: mv.cveId.toUpperCase(), severity: normalizeSeverityLabel(mv.severity) ?? 'none' });
      }
      const comps = Array.from(byPurl.values());
      const existing = store.getRuntimeAsset(assetId);
      const asset: RuntimeAsset = {
        id: assetId,
        source: 'defender-xdr',
        name: m.computerDnsName ?? m.id,
        platform: m.osPlatform ?? 'Endpoint',
        osVersion: m.osVersion ?? null,
        exposure: existing?.exposure ?? 'internal',
        criticality: m.exposureLevel?.toLowerCase() === 'high' ? 'high' : 'medium',
        linkedRepoId: existing?.linkedRepoId ?? null,
        imageDigest: null,
        riskScore: machineVulns.length > 0 ? 70 : 0,
        worstSeverity: machineVulns.length > 0 ? 'high' : 'none',
        kevCount: 0,
        componentCount: comps.length,
        affectedComponentCount: comps.length,
        lastSeenAt: new Date().toISOString(),
        syntheticDemo: false,
      };
      const parsed: ParsedSbomInput = {
        format: 'defender-mdvm', toolName: 'Microsoft Defender Vulnerability Management',
        documentName: asset.name, components: comps, vexStatements: [], warnings: [],
      };
      await ingestSbomIntoEstate(store, parsed, {
        asset, sourceType: 'defender-mdvm', live: opts.liveCveCheck ?? false, fetchFn,
      });
      synced += 1;
    }

    return { status: 'success', synced, message: `Synced ${synced} Defender XDR / MDVM endpoints.` };
  } catch (err) {
    return { status: 'partial', synced, message: err instanceof Error ? err.message : String(err) };
  }
}
