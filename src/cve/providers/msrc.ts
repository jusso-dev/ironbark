import type { IronbarkStore } from '../../db/database.js';
import type { SourceProvenance } from '../../types.js';
import { fetchJsonWithCache, type FetchLike } from '../http.js';
import { failProvenance, resolveSeverity } from './shared.js';

interface MsrcVulnResponse {
  cveNumber?: string;
  cveTitle?: string;
  releaseNumber?: string;
  description?: string;
  impact?: string;
  severity?: string;
  cweList?: string[];
  cvssScoreSet?: { baseScore?: number; vectorString?: string };
}

interface MsrcAffectedResponse {
  value?: Array<{
    product?: string;
    severity?: string;
    impact?: string;
    baseScore?: number;
    vectorString?: string;
    kbArticles?: Array<{ articleName?: string; fixedBuildNumber?: string }>;
    exploited?: boolean;
    exploitabilityAssessment?: string;
  }>;
}

export async function fetchMsrcCve(
  cveId: string,
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<{
  provenance: SourceProvenance;
  title?: string;
  description?: string;
  msrcSeverity?: string;
  impact?: string;
  cwes: string[];
}> {
  const id = cveId.trim().toUpperCase();
  const fetchedAt = new Date().toISOString();
  const [vulnRes, affRes] = await Promise.all([
    fetchJsonWithCache<MsrcVulnResponse>(
      `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/${encodeURIComponent(id)}`,
      { store: opts.store, fetchFn: opts.fetchFn },
    ),
    fetchJsonWithCache<MsrcAffectedResponse>(
      `https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24filter=cveNumber+eq+'${encodeURIComponent(id)}'&%24top=50`,
      { store: opts.store, fetchFn: opts.fetchFn },
    ),
  ]);

  if (!vulnRes.ok || !vulnRes.data?.cveNumber) {
    return { provenance: failProvenance('msrc', vulnRes.status, vulnRes.error, fetchedAt, [404, 200]), cwes: [] };
  }

  const v = vulnRes.data;
  const kbSet = new Set<string>();
  const buildSet = new Set<string>();
  const productSet = new Set<string>();
  let msrcSeverity = v.severity;
  let impact = v.impact;
  let exploitability: string | undefined;
  let exploited = false;
  let cvssScore = v.cvssScoreSet?.baseScore;
  let cvssVector = v.cvssScoreSet?.vectorString;

  for (const item of Array.isArray(affRes.data?.value) ? affRes.data.value : []) {
    if (item.product) productSet.add(item.product);
    if (!msrcSeverity && item.severity) msrcSeverity = item.severity;
    if (!impact && item.impact) impact = item.impact;
    if (item.exploited) exploited = true;
    if (!exploitability && item.exploitabilityAssessment) exploitability = item.exploitabilityAssessment;
    if (cvssScore == null && typeof item.baseScore === 'number') cvssScore = item.baseScore;
    if (!cvssVector && item.vectorString) cvssVector = item.vectorString;
    for (const kb of item.kbArticles ?? []) {
      if (kb.articleName) kbSet.add(/^\d+$/.test(kb.articleName) ? `KB${kb.articleName}` : kb.articleName);
      if (kb.fixedBuildNumber) buildSet.add(kb.fixedBuildNumber);
    }
  }
  if (!exploitability && exploited) exploitability = 'Exploitation Detected';

  const cwes = (v.cweList ?? [])
    .map((c) => c.match(/CWE-\d+/i)?.[0]?.toUpperCase())
    .filter((x): x is string => Boolean(x));

  return {
    provenance: {
      source: 'msrc',
      status: 'matched',
      fetchedAt,
      url: `https://msrc.microsoft.com/update-guide/vulnerability/${id}`,
      advisoryId: v.releaseNumber ?? id,
      severity: resolveSeverity(msrcSeverity, cvssScore),
      cvssScore,
      cvssVector,
      summary: v.cveTitle,
      fixedVersions: Array.from(buildSet),
      kbArticles: Array.from(kbSet),
      exploitability,
      rawMeta: { impact, affectedProductsCount: productSet.size },
    },
    title: v.cveTitle,
    description: v.description?.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(),
    msrcSeverity,
    impact,
    cwes,
  };
}

export async function fetchMsrcRecentUpdates(
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<Array<{ id: string; title: string; currentReleaseDate: string; cvrfUrl: string }>> {
  const res = await fetchJsonWithCache<{ value?: Array<{ ID?: string; DocumentTitle?: string; CurrentReleaseDate?: string; CvrfUrl?: string }> }>(
    'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
    { store: opts.store, fetchFn: opts.fetchFn, ttlMs: 30 * 60 * 1000 },
  );
  if (!res.ok || !Array.isArray(res.data?.value)) return [];
  return res.data.value
    .slice(-12)
    .reverse()
    .map((u) => ({
      id: u.ID ?? '',
      title: u.DocumentTitle ?? u.ID ?? '',
      currentReleaseDate: u.CurrentReleaseDate ?? '',
      cvrfUrl: u.CvrfUrl ?? '',
    }))
    .filter((u) => Boolean(u.id));
}
