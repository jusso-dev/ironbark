import type { IronbarkStore } from '../../db/database.js';
import type { SourceProvenance } from '../../types.js';
import { fetchJsonWithCache, type FetchLike } from '../http.js';
import { deriveSsvcDecision, failProvenance, resolveSeverity } from './shared.js';

interface MitreCve5Response {
  cveMetadata?: { cveId?: string; assignerShortName?: string; datePublished?: string; dateUpdated?: string };
  containers?: {
    cna?: {
      title?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      metrics?: Array<{
        cvssV3_1?: { baseScore?: number; vectorString?: string; baseSeverity?: string };
        cvssV4_0?: { baseScore?: number; vectorString?: string; baseSeverity?: string };
      }>;
      problemTypes?: Array<{ descriptions?: Array<{ cweId?: string }> }>;
    };
    adp?: Array<{
      metrics?: Array<{
        other?: { type?: string; content?: { options?: Array<Record<string, string>> } };
      }>;
    }>;
  };
}

export async function fetchMitreCve(
  cveId: string,
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<{
  provenance: SourceProvenance;
  title?: string;
  description?: string;
  cwes: string[];
  publishedAt?: string;
  modifiedAt?: string;
}> {
  const id = cveId.trim().toUpperCase();
  const fetchedAt = new Date().toISOString();
  const res = await fetchJsonWithCache<MitreCve5Response>(
    `https://cveawg.mitre.org/api/cve/${encodeURIComponent(id)}`,
    { store: opts.store, fetchFn: opts.fetchFn, ttlMs: 60 * 60 * 1000 },
  );
  if (!res.ok || !res.data?.cveMetadata?.cveId) {
    return { provenance: failProvenance('mitre-cve', res.status, res.error, fetchedAt), cwes: [] };
  }

  const cna = res.data.containers?.cna;
  const meta = res.data.cveMetadata;
  const cvssObj = cna?.metrics?.find((m) => m.cvssV3_1)?.cvssV3_1 ?? cna?.metrics?.find((m) => m.cvssV4_0)?.cvssV4_0;

  let ssvcDecision: string | undefined;
  for (const adp of res.data.containers?.adp ?? []) {
    for (const m of adp.metrics ?? []) {
      if (m.other?.type?.toLowerCase() === 'ssvc' && Array.isArray(m.other.content?.options)) {
        let exploitation: string | undefined;
        let automatable: string | undefined;
        for (const opt of m.other.content.options) {
          if (opt.Exploitation) exploitation = opt.Exploitation;
          if (opt.Automatable) automatable = opt.Automatable;
        }
        ssvcDecision = deriveSsvcDecision(exploitation, automatable);
      }
    }
  }

  const cwes = (cna?.problemTypes ?? [])
    .flatMap((p) => p.descriptions ?? [])
    .map((d) => d.cweId?.toUpperCase())
    .filter((x): x is string => Boolean(x));

  return {
    provenance: {
      source: 'mitre-cve',
      status: 'matched',
      fetchedAt,
      url: `https://www.cve.org/CVERecord?id=${id}`,
      advisoryId: id,
      severity: resolveSeverity(cvssObj?.baseSeverity, cvssObj?.baseScore),
      cvssScore: cvssObj?.baseScore,
      cvssVector: cvssObj?.vectorString,
      summary: cna?.title ?? (meta.assignerShortName ? `CNA: ${meta.assignerShortName}` : undefined),
      ssvcDecision,
    },
    title: cna?.title,
    description: cna?.descriptions?.find((d) => d.lang?.startsWith('en'))?.value ?? cna?.descriptions?.[0]?.value,
    cwes,
    publishedAt: meta.datePublished,
    modifiedAt: meta.dateUpdated,
  };
}
