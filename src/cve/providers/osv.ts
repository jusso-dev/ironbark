import type { IronbarkStore } from '../../db/database.js';
import { canonicalizePackageName, normalizeEcosystem, toOsvEcosystem } from '../../sbom/purl.js';
import type { NormalizedComponent, PackageAdvisory, SourceProvenance } from '../../types.js';
import { fetchJsonWithCache, type FetchLike } from '../http.js';
import { normalizeSeverityLabel } from '../risk.js';
import { chunk, failProvenance, pushToMap } from './shared.js';

interface OsvVulnRecord {
  id: string;
  aliases?: string[];
  summary?: string;
  published?: string;
  database_specific?: { severity?: string };
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{
      events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
    }>;
  }>;
}

interface OsvQueryBatchResponse {
  results?: Array<{ vulns?: Array<{ id: string }>; next_page_token?: string }>;
}

export async function fetchOsvVuln(
  id: string,
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<{
  provenance: SourceProvenance;
  record: OsvVulnRecord | null;
  aliases: string[];
}> {
  const cleanId = id.trim();
  const fetchedAt = new Date().toISOString();
  const res = await fetchJsonWithCache<OsvVulnRecord>(
    `https://api.osv.dev/v1/vulns/${encodeURIComponent(cleanId)}`,
    { store: opts.store, fetchFn: opts.fetchFn, ttlMs: 30 * 60 * 1000 },
  );
  if (!res.ok || !res.data?.id) {
    return { provenance: failProvenance('osv', res.status, res.error, fetchedAt), record: null, aliases: [] };
  }

  const rec = res.data;
  const fixedSet = new Set<string>();
  for (const aff of rec.affected ?? []) {
    for (const r of aff.ranges ?? []) {
      for (const ev of r.events ?? []) if (ev.fixed) fixedSet.add(ev.fixed);
    }
  }

  return {
    provenance: {
      source: 'osv',
      status: 'matched',
      fetchedAt,
      url: `https://osv.dev/vulnerability/${rec.id}`,
      advisoryId: rec.id,
      severity: normalizeSeverityLabel(rec.database_specific?.severity),
      summary: rec.summary,
      fixedVersions: Array.from(fixedSet),
    },
    record: rec,
    aliases: rec.aliases ?? [],
  };
}

function extractOsvRanges(rec: OsvVulnRecord, ecosystem: string, canonicalName: string): { ranges: string[]; fixed: string[] } {
  const ranges: string[] = [];
  const fixedSet = new Set<string>();
  for (const aff of rec.affected ?? []) {
    const affEco = aff.package?.ecosystem ? normalizeEcosystem(aff.package.ecosystem) : ecosystem;
    const affCanon = aff.package?.name ? canonicalizePackageName(affEco, aff.package.name) : canonicalName;
    if (affEco !== ecosystem || affCanon !== canonicalName) continue;
    for (const rng of aff.ranges ?? []) {
      let currentIntroduced: string | undefined;
      let emitted = false;
      for (const ev of rng.events ?? []) {
        if (ev.introduced !== undefined) {
          if (currentIntroduced !== undefined && !emitted) {
            ranges.push(currentIntroduced === '0' ? '>= 0' : `>= ${currentIntroduced}`);
          }
          currentIntroduced = ev.introduced;
          emitted = false;
        }
        if (ev.fixed !== undefined) {
          fixedSet.add(ev.fixed);
          ranges.push(currentIntroduced && currentIntroduced !== '0' ? `>= ${currentIntroduced}, < ${ev.fixed}` : `< ${ev.fixed}`);
          currentIntroduced = undefined;
          emitted = true;
        }
        if (ev.last_affected !== undefined) {
          ranges.push(
            currentIntroduced && currentIntroduced !== '0'
              ? `>= ${currentIntroduced}, <= ${ev.last_affected}`
              : `<= ${ev.last_affected}`,
          );
          currentIntroduced = undefined;
          emitted = true;
        }
      }
      if (currentIntroduced !== undefined && !emitted) {
        ranges.push(currentIntroduced === '0' ? '>= 0' : `>= ${currentIntroduced}`);
      }
    }
  }
  return { ranges, fixed: Array.from(fixedSet) };
}

export async function queryOsvBatch(
  components: NormalizedComponent[],
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<{
  covered: Set<string>;
  incompleteDetails: Set<string>;
  advisoriesByPurl: Map<string, PackageAdvisory[]>;
  cvesDiscovered: Set<string>;
}> {
  const covered = new Set<string>();
  const incompleteDetails = new Set<string>();
  const advisoriesByPurl = new Map<string, PackageAdvisory[]>();
  const cvesDiscovered = new Set<string>();
  if (components.length === 0) return { covered, incompleteDetails, advisoriesByPurl, cvesDiscovered };

  const items: Array<{ query: { package: { ecosystem: string; name: string } | { purl: string }; version?: string }; comp: NormalizedComponent }> = [];
  for (const c of components) {
    const osvEco = toOsvEcosystem(c.ecosystem);
    if (osvEco) items.push({ query: { package: { ecosystem: osvEco, name: c.name }, version: c.version }, comp: c });
    else if (c.purl.startsWith('pkg:')) items.push({ query: { package: { purl: c.purl } }, comp: c });
  }

  const batches = chunk(items, 1000);
  const batchResponses = await Promise.all(
    batches.map((b) =>
      fetchJsonWithCache<OsvQueryBatchResponse>('https://api.osv.dev/v1/querybatch', {
        store: opts.store,
        fetchFn: opts.fetchFn,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ queries: b.map((x) => x.query) }),
        ttlMs: 15 * 60 * 1000,
        timeoutMs: 12000,
      }),
    ),
  );

  const hitVulnsById = new Map<string, NormalizedComponent[]>();
  batchResponses.forEach((res, bIdx) => {
    const slice = batches[bIdx]!;
    if (!res.ok || !Array.isArray(res.data?.results)) return;
    res.data.results.forEach((entry, idx) => {
      const comp = slice[idx]?.comp;
      if (!comp || !entry || typeof entry !== 'object' || (entry.vulns !== undefined && !Array.isArray(entry.vulns))) return;
      if (!entry.vulns?.some((v) => !v?.id) && !entry.next_page_token) covered.add(comp.purl);
      for (const v of entry.vulns ?? []) {
        if (v.id) pushToMap(hitVulnsById, v.id, comp);
      }
    });
  });

  const uniqueVulnIds = Array.from(hitVulnsById.keys()).slice(0, 45);
  const details = await Promise.all(uniqueVulnIds.map((vid) => fetchOsvVuln(vid, opts)));
  const byId = new Map(details.filter((d) => d.record).map((d) => [d.record!.id, d]));

  for (const [id, comps] of hitVulnsById) {
    const det = byId.get(id);
    const rec: OsvVulnRecord = det?.record ?? { id };
    if (!det?.record) for (const comp of comps) incompleteDetails.add(comp.purl);

    const cveAlias = rec.id.startsWith('CVE-')
      ? rec.id.toUpperCase()
      : (rec.aliases ?? []).find((a) => a.toUpperCase().startsWith('CVE-'))?.toUpperCase() ?? null;
    if (cveAlias) cvesDiscovered.add(cveAlias);
    const malicious = rec.id.startsWith('MAL-') || (rec.aliases ?? []).some((a) => a.startsWith('MAL-'));
    const rangeCache = new Map<string, { ranges: string[]; fixed: string[] }>();

    for (const comp of comps) {
      const pkgKey = `${comp.ecosystem}:${comp.canonicalName}`;
      let extracted = rangeCache.get(pkgKey);
      if (!extracted) {
        extracted = extractOsvRanges(rec, comp.ecosystem, comp.canonicalName);
        rangeCache.set(pkgKey, extracted);
      }
      pushToMap(advisoriesByPurl, comp.purl, {
        advisoryId: rec.id,
        cveId: cveAlias,
        aliases: Array.from(new Set([...(rec.aliases ?? []), rec.id])),
        source: 'osv',
        ecosystem: comp.ecosystem,
        packageName: comp.name,
        canonicalName: comp.canonicalName,
        title: rec.summary ?? rec.id,
        severity: malicious ? 'critical' : det?.provenance.severity ?? 'none',
        cvssScore: null,
        ranges: extracted.ranges.length > 0 ? extracted.ranges : [`= ${comp.version}`],
        fixedVersions: extracted.fixed,
        malicious,
        publishedAt: rec.published ?? null,
        url: `https://osv.dev/vulnerability/${rec.id}`,
      });
    }
  }

  return { covered, incompleteDetails, advisoriesByPurl, cvesDiscovered };
}
