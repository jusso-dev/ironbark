import type { IronbarkStore } from '../../db/database.js';
import { canonicalizePackageName, normalizeEcosystem, toSecurityContextEcosystem } from '../../sbom/purl.js';
import type { NormalizedComponent, PackageAdvisory, SourceProvenance } from '../../types.js';
import { fetchJsonWithCache, type FetchLike } from '../http.js';
import { chunk, failProvenance, pushToMap, resolveSeverity } from './shared.js';

interface ScCveResponse {
  description?: string;
  severity?: string;
  cvss_score?: number;
  cvss_vector?: string;
  epss_score?: number;
  epss_percentile?: number;
  vulncheck_known_exploited?: boolean;
  public_exploit?: boolean;
  public_exploit_count?: number;
  nuclei_templates?: Array<{ id?: string; url?: string }>;
}

interface ScStackResponse {
  items?: Array<{
    input?: string;
    package?: string;
    version?: string;
    status?: string;
    malicious?: boolean;
    fixed_version?: string;
    advisory_rows?: Array<{
      advisory_id?: string;
      cve?: string;
      name?: string;
      severity?: string;
      cvss_score?: number;
      ranges?: string[];
      fixed_in?: string[];
      exploitation?: {
        public_exploit?: boolean;
        public_exploit_count?: number;
        nuclei_template?: { id?: string; url?: string } | null;
      };
    }>;
  }>;
}

export async function fetchSecurityContextCve(
  cveId: string,
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<{
  provenance: SourceProvenance;
  publicExploitCount: number;
  vulncheckKev: boolean;
  nucleiTemplates: Array<{ id: string; url: string }>;
  epssScore?: number;
  epssPercentile?: number;
}> {
  const id = cveId.trim().toUpperCase();
  const fetchedAt = new Date().toISOString();
  const res = await fetchJsonWithCache<ScCveResponse>(
    `https://api.securitycontext.com/v1/cves/${encodeURIComponent(id)}?include=templates`,
    { store: opts.store, fetchFn: opts.fetchFn, ttlMs: 30 * 60 * 1000 },
  );
  if (!res.ok || !res.data) {
    return {
      provenance: failProvenance('securitycontext', res.status, res.error, fetchedAt),
      publicExploitCount: 0,
      vulncheckKev: false,
      nucleiTemplates: [],
    };
  }

  const d = res.data;
  const templates = (d.nuclei_templates ?? [])
    .filter((t) => t.id)
    .map((t) => ({ id: t.id!, url: t.url ?? `https://securitycontext.com/templates/${t.id}` }));

  return {
    provenance: {
      source: 'securitycontext',
      status: 'matched',
      fetchedAt,
      url: `https://securitycontext.com/cve/${id}`,
      advisoryId: id,
      severity: resolveSeverity(d.severity, d.cvss_score),
      cvssScore: d.cvss_score,
      cvssVector: d.cvss_vector,
      summary: d.description,
      rawMeta: {
        publicExploitCount: d.public_exploit_count ?? 0,
        nucleiTemplates: templates.length,
        vulncheckKev: Boolean(d.vulncheck_known_exploited),
      },
    },
    publicExploitCount: d.public_exploit_count ?? (d.public_exploit ? 1 : 0),
    vulncheckKev: Boolean(d.vulncheck_known_exploited),
    nucleiTemplates: templates,
    epssScore: d.epss_score,
    epssPercentile: d.epss_percentile,
  };
}

export async function querySecurityContextStack(
  components: NormalizedComponent[],
  opts: { store?: IronbarkStore; fetchFn?: FetchLike } = {},
): Promise<{
  covered: Set<string>;
  advisoriesByPurl: Map<string, PackageAdvisory[]>;
  cvesDiscovered: Set<string>;
  scMetaByCve: Map<string, { publicExploitCount: number; nucleiTemplateCount: number }>;
}> {
  const covered = new Set<string>();
  const advisoriesByPurl = new Map<string, PackageAdvisory[]>();
  const cvesDiscovered = new Set<string>();
  const scMetaByCve = new Map<string, { publicExploitCount: number; nucleiTemplateCount: number }>();

  const tokens: string[] = [];
  const purlByToken = new Map<string, string[]>();
  for (const c of components) {
    const scEco = toSecurityContextEcosystem(c.ecosystem);
    if (!scEco) continue;
    const token = `${scEco}/${c.name}@${c.version}`;
    if (!purlByToken.has(token)) tokens.push(token);
    pushToMap(purlByToken, token, c.purl);
  }
  if (tokens.length === 0) return { covered, advisoriesByPurl, cvesDiscovered, scMetaByCve };

  // Cap stack chunks to respect the 60 req/min anonymous rate limit on massive monorepo SBOMs
  const chunks = chunk(tokens.slice(0, 500 * 6), 500);
  const responses = await Promise.all(
    chunks.map((pkgs) =>
      fetchJsonWithCache<ScStackResponse>('https://api.securitycontext.com/v1/stack', {
        store: opts.store,
        fetchFn: opts.fetchFn,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ packages: pkgs }),
        ttlMs: 15 * 60 * 1000,
      }),
    ),
  );

  for (const res of responses) {
    if (!res.ok || !Array.isArray(res.data?.items)) continue;
    for (const item of res.data.items) {
      const inputToken = item.input ?? (item.package && item.version ? `${item.package}@${item.version}` : '');
      const matchedPurls = purlByToken.get(inputToken) ?? [];
      if (item.status === 'clean' || (item.status === 'affected' && item.advisory_rows?.length)) {
        for (const purl of matchedPurls) covered.add(purl);
      }
      if (item.status !== 'affected' || !Array.isArray(item.advisory_rows)) continue;
      const [ecoRaw, ...nameParts] = (item.package ?? '').split('/');
      const normEco = normalizeEcosystem(ecoRaw ?? '');
      const pkgName = nameParts.join('/') || (item.package ?? '');

      for (const row of item.advisory_rows) {
        const cveId = row.cve?.toUpperCase() ?? null;
        if (cveId) {
          cvesDiscovered.add(cveId);
          scMetaByCve.set(cveId, {
            publicExploitCount: row.exploitation?.public_exploit_count ?? (row.exploitation?.public_exploit ? 1 : 0),
            nucleiTemplateCount: row.exploitation?.nuclei_template ? 1 : 0,
          });
        }
        const adv: PackageAdvisory = {
          advisoryId: row.advisory_id ?? cveId ?? 'SC-ADVISORY',
          cveId,
          aliases: cveId ? [cveId] : [],
          source: 'securitycontext',
          ecosystem: normEco,
          packageName: pkgName,
          canonicalName: canonicalizePackageName(normEco, pkgName),
          title: row.name ?? row.advisory_id ?? cveId ?? 'SecurityContext Advisory',
          severity: resolveSeverity(row.severity, row.cvss_score),
          cvssScore: row.cvss_score ?? null,
          ranges: row.ranges?.length ? row.ranges : [`= ${item.version ?? inputToken.slice(inputToken.lastIndexOf('@') + 1)}`],
          fixedVersions: row.fixed_in ?? (item.fixed_version ? [item.fixed_version] : []),
          malicious: Boolean(item.malicious),
          publishedAt: null,
          url: cveId ? `https://securitycontext.com/cve/${cveId}` : null,
        };
        for (const purl of matchedPurls) pushToMap(advisoriesByPurl, purl, adv);
      }
    }
  }

  return { covered, advisoriesByPurl, cvesDiscovered, scMetaByCve };
}
