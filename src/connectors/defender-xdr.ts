import { z } from 'zod';
import type { FetchLike } from '../cve/http.js';
import { normalizeSeverityLabel } from '../cve/risk.js';
import type { IronbarkStore } from '../db/database.js';
import type { NormalizedComponent, RuntimeAsset } from '../types.js';
import {
  acquireEntraToken,
  addDefenderComponentFinding,
  collectODataPages,
  hasEntraCredentials,
  ingestDefenderAsset,
  readEntraCredentials,
} from './shared.js';

const DEFENDER_ORIGIN = 'https://api.securitycenter.microsoft.com';
const DEFENDER_SCOPE = 'https://api.securitycenter.microsoft.com/.default';

const machineSchema = z.object({
  id: z.string().min(1),
  computerDnsName: z.string().nullish(),
  osPlatform: z.string().nullish(),
  osVersion: z.string().nullish(),
  exposureLevel: z.string().nullish(),
});

const findingSchema = z.object({
  machineId: z.string().min(1),
  cveId: z.string().min(1),
  severity: z.string().nullish(),
  productName: z.string().nullish(),
  productVersion: z.string().nullish(),
});

export function isDefenderXdrConfigured(): boolean {
  return hasEntraCredentials(readEntraCredentials(['DEFENDER'], ['DEFENDER_ACCESS_TOKEN']));
}

export async function syncDefenderXdr(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; liveCveCheck?: boolean } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const creds = readEntraCredentials(['DEFENDER'], ['DEFENDER_ACCESS_TOKEN']);
  if (!hasEntraCredentials(creds)) {
    return {
      status: 'not_configured',
      synced: 0,
      message: 'Configure DEFENDER_TENANT_ID, DEFENDER_CLIENT_ID, DEFENDER_CLIENT_SECRET (or DEFENDER_ACCESS_TOKEN).',
    };
  }

  let synced = 0;
  try {
    const token = await acquireEntraToken(creds, DEFENDER_SCOPE, fetchFn);
    if (!token) return { status: 'error', synced, message: 'Defender token acquisition failed' };
    const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
    const [machines, findings] = await Promise.all([
      collectODataPages({
        initialPath: '/api/machines?$top=50',
        origin: DEFENDER_ORIGIN,
        pathPrefix: '/api/',
        nextLinkKey: '@odata.nextLink',
        schema: machineSchema,
        headers,
        fetchFn,
        maxPages: 50,
        label: 'Defender collection',
      }),
      collectODataPages({
        initialPath: '/api/vulnerabilities/machinesVulnerabilities?$top=200',
        origin: DEFENDER_ORIGIN,
        pathPrefix: '/api/',
        nextLinkKey: '@odata.nextLink',
        schema: findingSchema,
        headers,
        fetchFn,
        maxPages: 50,
        label: 'Defender collection',
      }),
    ]);

    const vulnsByMachine = new Map<string, typeof findings>();
    for (const v of findings) {
      const list = vulnsByMachine.get(v.machineId) ?? [];
      list.push(v);
      vulnsByMachine.set(v.machineId, list);
    }

    for (const m of machines) {
      const assetId = `defender-xdr:${m.id}`;
      const byPurl = new Map<string, NormalizedComponent>();
      const ecosystem = (m.osPlatform ?? '').toLowerCase().includes('windows') ? 'windows' : 'generic';
      for (const mv of vulnsByMachine.get(m.id) ?? []) {
        addDefenderComponentFinding(byPurl, {
          ecosystem,
          name: mv.productName ?? 'windows-component',
          version: mv.productVersion ?? '0.0.0',
          cveIds: [mv.cveId],
          severity: normalizeSeverityLabel(mv.severity) ?? 'none',
        });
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
        riskScore: 0,
        worstSeverity: 'none',
        kevCount: 0,
        componentCount: comps.length,
        affectedComponentCount: 0,
        lastSeenAt: new Date().toISOString(),
        syntheticDemo: false,
      };
      await ingestDefenderAsset(store, asset, comps, 'Microsoft Defender Vulnerability Management', {
        live: opts.liveCveCheck,
        fetchFn,
      });
      synced += 1;
    }

    return { status: 'success', synced, message: `Synced ${synced} Defender XDR / MDVM endpoints.` };
  } catch (err) {
    return { status: 'partial', synced, message: err instanceof Error ? err.message : String(err) };
  }
}
