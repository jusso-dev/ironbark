import type { IronbarkStore } from '../../db/database.js';
import { maxSeverity, type CorrelatedCve, type SourceProvenance } from '../../types.js';
import { fetchJsonWithCache, type FetchLike } from '../http.js';

interface CisaKevCatalog {
  vulnerabilities?: Array<{
    cveID: string;
    vulnerabilityName?: string;
    dateAdded?: string;
    dueDate?: string;
    knownRansomwareCampaignUse?: string;
  }>;
}

export interface KevEntry {
  cveId: string;
  dateAdded: string | null;
  dueDate: string | null;
  ransomwareUse: string | null;
  vulnerabilityName?: string;
}

const KEV_FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const KEV_PORTAL_URL = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';

function kevProvenance(cveId: string, entry: KevEntry, fetchedAt: string, includeMeta = false): SourceProvenance {
  return {
    source: 'cisa-kev',
    status: 'matched',
    fetchedAt,
    url: KEV_PORTAL_URL,
    advisoryId: cveId,
    severity: 'critical',
    summary: entry.vulnerabilityName ?? 'Known Exploited Vulnerability',
    ...(includeMeta
      ? { rawMeta: { dateAdded: entry.dateAdded, dueDate: entry.dueDate, ransomwareUse: entry.ransomwareUse } }
      : {}),
  };
}

export async function loadKevMap(
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<Map<string, KevEntry>> {
  const res = await fetchJsonWithCache<CisaKevCatalog>(KEV_FEED_URL, {
    store: opts.store,
    fetchFn: opts.fetchFn,
    ttlMs: 6 * 60 * 60 * 1000,
    timeoutMs: 12000,
  });

  const map = new Map<string, KevEntry>();
  if (!res.ok || !Array.isArray(res.data?.vulnerabilities)) return map;
  for (const v of res.data.vulnerabilities) {
    if (!v.cveID) continue;
    const up = v.cveID.toUpperCase();
    map.set(up, {
      cveId: up,
      dateAdded: v.dateAdded ?? null,
      dueDate: v.dueDate ?? null,
      ransomwareUse: v.knownRansomwareCampaignUse ?? null,
      vulnerabilityName: v.vulnerabilityName,
    });
  }
  if (map.size) opts.store?.cacheKevMembers([...map.keys()]);
  return map;
}

export async function lookupCisaKev(
  cveId: string,
  opts: { store?: IronbarkStore; fetchFn?: FetchLike; kevMap?: Map<string, KevEntry> } = {},
): Promise<{ provenance: SourceProvenance; entry: KevEntry | null }> {
  const id = cveId.trim().toUpperCase();
  const fetchedAt = new Date().toISOString();
  const kevMap = opts.kevMap ?? (await loadKevMap(opts));
  if (kevMap.size === 0) {
    return { provenance: { source: 'cisa-kev', status: 'error', fetchedAt, summary: 'KEV catalog unavailable' }, entry: null };
  }
  const entry = kevMap.get(id) ?? null;
  if (!entry) return { provenance: { source: 'cisa-kev', status: 'not_found', fetchedAt }, entry: null };
  return { provenance: kevProvenance(id, entry, fetchedAt, true), entry };
}

export async function syncCisaKev(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike } = {},
): Promise<{ total: number; estateMatches: number; matched: number; updated: number; skipped: number }> {
  const kevMap = await loadKevMap({ store, fetchFn: opts.fetchFn });
  if (kevMap.size === 0) return { total: 0, estateMatches: 0, matched: 0, updated: 0, skipped: 0 };

  let estateMatches = 0;
  let matched = 0;
  const toUpdate: Array<{ existing: CorrelatedCve; entry: KevEntry }> = [];

  for (const cveId of store.listCveIds()) {
    const entry = kevMap.get(cveId.toUpperCase());
    if (!entry) continue;
    const existing = store.getCveById(cveId);
    if (!existing) continue;
    matched += 1;
    const blast = store.getEstateBlastRadius(existing.cveId);
    if (blast.repositories.length > 0 || blast.assets.length > 0) estateMatches += 1;
    if (!existing.cisaKev) toUpdate.push({ existing, entry });
  }

  if (toUpdate.length > 0) {
    const now = new Date().toISOString();
    store.transaction(() => {
      for (const { existing, entry } of toUpdate) {
        const updatedSources = existing.sources.filter((s) => s.source !== 'cisa-kev');
        updatedSources.push(kevProvenance(existing.cveId, entry, now));
        store.upsertCve({
          ...existing,
          cisaKev: true,
          cisaKevDateAdded: entry.dateAdded,
          cisaKevDueDate: entry.dueDate,
          cisaRansomwareUse: entry.ransomwareUse,
          severity: maxSeverity(existing.severity, 'high'),
          sources: updatedSources,
        });
        store.insertEscalation({
          id: `esc-kev-${existing.cveId}`,
          cveId: existing.cveId,
          kind: 'cisa_kev_added',
          title: `CISA KEV: ${existing.cveId} (${entry.vulnerabilityName ?? existing.title})`,
          severity: 'critical',
          source: 'cisa-kev',
          occurredAt: entry.dateAdded ? `${entry.dateAdded}T00:00:00Z` : now,
          url: KEV_PORTAL_URL,
        });
      }
    });
  }

  return { total: kevMap.size, estateMatches, matched, updated: toUpdate.length, skipped: kevMap.size - matched };
}
