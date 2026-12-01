import { randomUUID } from 'node:crypto';
import { maxSeverity, SEVERITY_RANK, type IronbarkStore } from '../db/database.js';
import { toSecurityContextEcosystem, toCveNowEcosystem } from '../sbom/purl.js';
import { loadStackEvidence, normalizeAdvisoryId, packageSources, summarizeStack } from './stack-result.js';
export { normalizeAdvisoryId } from './stack-result.js';
import {
  ALL_DATABASES,
  type CorrelatedCve,
  type CveNowEnrichment,
  type DatabaseId,
  type IngestedSbom,
  type NormalizedComponent,
  type PackageAdvisory,
  type ParsedSbomInput,
  type PwnWatchIncidentRef,
  type RepositoryRecord,
  type RuntimeAsset,
  type Severity,
  type SourceProvenance,
  type StackEvaluationResult,
} from '../types.js';
import type { FetchLike } from './http.js';
import { checkCveNowPackages, fetchCveNowEntry, syncCveNowEarlyWarnings } from './providers/cvenow.js';
import { fetchEpssScores } from './providers/epss.js';
import { fetchGhsaByCve } from './providers/ghsa.js';
import { loadKevMap, lookupCisaKev, type KevEntry } from './providers/kev.js';
import { fetchMitreCve } from './providers/mitre.js';
import { fetchMsrcCve } from './providers/msrc.js';
import { fetchNvdCve } from './providers/nvd.js';
import { fetchOsvVuln, queryOsvBatch } from './providers/osv.js';
import { syncPwnWatchIncidents } from './providers/pwnwatch.js';
import { fetchSecurityContextCve, querySecurityContextStack } from './providers/securitycontext.js';
import { applyRiskToAsset, applyRiskToRepository, severityFromCvss } from './risk.js';

export function dedupeAliases(items: string[]): string[] {
  const seen = new Map<string, string>();
  for (const raw of items) {
    const clean = raw.trim();
    if (!clean) continue;
    const norm = normalizeAdvisoryId(clean);
    if (!seen.has(norm)) {
      seen.set(norm, norm);
    }
  }
  return Array.from(seen.values());
}

export class CveCacheMiss extends Error {}
export class IncompleteScan extends Error {
  constructor(readonly evaluation: StackEvaluationResult) {
    super('Incomplete live scan. The active snapshot was preserved.');
  }
}

export async function correlateCve(
  store: IronbarkStore,
  rawCveId: string,
  opts: { live?: boolean; fetchFn?: FetchLike; refreshIncidents?: boolean; kevMap?: Map<string, KevEntry> } = {},
): Promise<{
  cve: CorrelatedCve;
  blastRadius: ReturnType<IronbarkStore['getEstateBlastRadius']>;
}> {
  const cveId = normalizeAdvisoryId(rawCveId);
  const existing = store.getCve(cveId);

  if (opts.live && opts.refreshIncidents) {
    await Promise.allSettled([
      syncPwnWatchIncidents(store, { fetchFn: opts.fetchFn, maxItems: 100 }),
      syncCveNowEarlyWarnings(store, { fetchFn: opts.fetchFn }),
    ]);
  }

  if (!opts.live) {
    if (!existing) throw new CveCacheMiss(`No cached record for ${cveId}`);
    return {
      cve: existing,
      blastRadius: store.getEstateBlastRadius(existing.cveId),
    };
  }

  const [msrcRes, cveNowRes, scRes, osvRes, ghsaRes, nvdRes, mitreRes, kevRes, epssRes] =
    await Promise.allSettled([
      fetchMsrcCve(cveId, { store, fetchFn: opts.fetchFn }),
      fetchCveNowEntry(cveId, { store, fetchFn: opts.fetchFn }),
      fetchSecurityContextCve(cveId, { store, fetchFn: opts.fetchFn }),
      fetchOsvVuln(cveId, { store, fetchFn: opts.fetchFn }),
      fetchGhsaByCve(cveId, { store, fetchFn: opts.fetchFn }),
      fetchNvdCve(cveId, { store, fetchFn: opts.fetchFn }),
      fetchMitreCve(cveId, { store, fetchFn: opts.fetchFn }),
      lookupCisaKev(cveId, { store, fetchFn: opts.fetchFn, kevMap: opts.kevMap }),
      fetchEpssScores([cveId], { store, fetchFn: opts.fetchFn }),
    ]);

  const incidents = store.findIncidentsForCve(cveId);
  const pwnWatchRefs: PwnWatchIncidentRef[] = incidents
    .filter((i) => i.source === 'pwnwatch')
    .map((i) => ({
      slug: i.slug,
      title: i.title,
      category: i.category === 'breach' || i.category === 'supply-chain' ? i.category : 'patch',
      status: i.status === 'closed' ? 'closed' : 'live',
      severity: i.severity,
      patchStatus: i.patchStatus,
      product: i.product,
      url: i.url,
      updatedAt: i.updatedAt,
      summary: i.summary,
      tags: i.tags,
      affectedVersions: i.affectedVersions,
      fixedVersions: i.fixedVersions,
    }));

  const provenanceMap = new Map<DatabaseId, SourceProvenance>();
  for (const prev of existing?.sources ?? []) {
    provenanceMap.set(prev.source, prev);
  }

  const msrc = msrcRes.status === 'fulfilled' ? msrcRes.value : null;
  const cvenow = cveNowRes.status === 'fulfilled' ? cveNowRes.value : null;
  const sc = scRes.status === 'fulfilled' ? scRes.value : null;
  const osv = osvRes.status === 'fulfilled' ? osvRes.value : null;
  const ghsa = ghsaRes.status === 'fulfilled' ? ghsaRes.value : null;
  const nvd = nvdRes.status === 'fulfilled' ? nvdRes.value : null;
  const mitre = mitreRes.status === 'fulfilled' ? mitreRes.value : null;
  const kev = kevRes.status === 'fulfilled' ? kevRes.value : null;
  const epssMap = epssRes.status === 'fulfilled' ? epssRes.value : null;

  for (const item of [msrc?.provenance, cvenow?.provenance, sc?.provenance, osv?.provenance, ghsa?.provenance, nvd?.provenance, mitre?.provenance, kev?.provenance]) {
    if (item && (item.status === 'matched' || !provenanceMap.has(item.source))) {
      provenanceMap.set(item.source, item);
    }
  }

  const epssProv = epssMap?.provenanceByCve.get(cveId);
  if (epssProv && (epssProv.status === 'matched' || !provenanceMap.has('first-epss'))) {
    provenanceMap.set('first-epss', epssProv);
  }

  if (pwnWatchRefs.length > 0) {
    const primary = pwnWatchRefs[0]!;
    provenanceMap.set('pwnwatch', {
      source: 'pwnwatch',
      status: 'matched',
      fetchedAt: new Date().toISOString(),
      url: primary.url,
      advisoryId: primary.slug,
      severity: primary.severity,
      summary: primary.title,
      fixedVersions: primary.fixedVersions,
    });
  } else if (!provenanceMap.has('pwnwatch')) {
    provenanceMap.set('pwnwatch', {
      source: 'pwnwatch',
      status: 'not_found',
      fetchedAt: new Date().toISOString(),
    });
  }

  const sources = ALL_DATABASES.map(
    (id) =>
      provenanceMap.get(id) ?? {
        source: id,
        status: 'skipped' as const,
        fetchedAt: new Date().toISOString(),
      },
  );

  // Merge aliases
  const aliases = dedupeAliases([
    ...(existing?.aliases ?? []),
    ...(cvenow?.aliases ?? []),
    ...(osv?.aliases ?? []),
    ...(ghsa?.ghsaIds ?? []),
  ]).filter((a) => a.toUpperCase() !== cveId.toUpperCase());

  const title =
    msrc?.title ??
    mitre?.title ??
    cvenow?.title ??
    ghsa?.title ??
    existing?.title ??
    `${cveId} Vulnerability Record`;

  const description =
    nvd?.description ??
    mitre?.description ??
    msrc?.description ??
    ghsa?.description ??
    existing?.description ??
    'No description retrieved from vulnerability databases.';

  const cvssScore =
    nvd?.cvssScore ??
    msrc?.cvssScore ??
    cvenow?.cvssScore ??
    ghsa?.cvssScore ??
    mitre?.cvssScore ??
    sc?.cvssScore ??
    existing?.cvssScore ??
    null;

  const cvssVector =
    nvd?.cvssVector ??
    msrc?.cvssVector ??
    cvenow?.cvssVector ??
    ghsa?.cvssVector ??
    mitre?.cvssVector ??
    existing?.cvssVector ??
    null;

  const epssEntry = epssMap?.scores.get(cveId);
  const epssScore = epssEntry?.epss ?? sc?.epssScore ?? existing?.epssScore ?? null;
  const epssPercentile = epssEntry?.percentile ?? sc?.epssPercentile ?? existing?.epssPercentile ?? null;

  const cisaKev = Boolean(kev?.entry) || Boolean(existing?.cisaKev);
  const vulncheckKev = Boolean(sc?.vulncheckKev) || Boolean(existing?.vulncheckKev);

  // Consensus detection across matched sources with a severity verdict
  const sevEntries: Array<{ source: DatabaseId; severity: Severity; cvssScore?: number }> = [];
  for (const s of sources) {
    if (s.status === 'matched' && s.severity && s.severity !== 'none') {
      sevEntries.push({ source: s.source, severity: s.severity, cvssScore: s.cvssScore });
    }
  }
  const uniqueSevs = new Set(sevEntries.map((e) => e.severity));
  let consensusStatus: CorrelatedCve['consensusStatus'] = 'single_source';
  if (sevEntries.length > 1) {
    consensusStatus = uniqueSevs.size > 1 ? 'divergent_severity' : 'consensus';
  }

  let canonicalSeverity: Severity = existing?.severity ?? 'none';
  for (const e of sevEntries) {
    canonicalSeverity = maxSeverity(canonicalSeverity, e.severity);
  }
  if (canonicalSeverity === 'none' && cvssScore !== null) {
    canonicalSeverity = severityFromCvss(cvssScore);
  }
  if (cisaKev && SEVERITY_RANK[canonicalSeverity] < SEVERITY_RANK.high) {
    canonicalSeverity = 'high';
  }

  const cwes = Array.from(
    new Set([
      ...(existing?.cwes ?? []),
      ...(msrc?.cwes ?? []),
      ...(nvd?.cwes ?? []),
      ...(mitre?.cwes ?? []),
      ...(ghsa?.cwes ?? []),
      ...(cvenow?.cwes ?? []),
    ]),
  );

  const cveNowMerged: CveNowEnrichment | null = cvenow?.enrichment ?? existing?.cveNow ?? null;
  const merged: CorrelatedCve = {
    cveId,
    aliases,
    title,
    description,
    severity: canonicalSeverity,
    cvssScore,
    cvssVector,
    epssScore,
    epssPercentile,
    cisaKev,
    cisaKevDateAdded: kev?.entry?.dateAdded ?? existing?.cisaKevDateAdded ?? null,
    cisaKevDueDate: kev?.entry?.dueDate ?? existing?.cisaKevDueDate ?? null,
    cisaRansomwareUse: kev?.entry?.ransomwareUse ?? existing?.cisaRansomwareUse ?? null,
    vulncheckKev,
    msrcExploitability: msrc?.exploitability ?? existing?.msrcExploitability ?? null,
    msrcSeverity: msrc?.msrcSeverity ?? existing?.msrcSeverity ?? null,
    msrcImpact: msrc?.impact ?? existing?.msrcImpact ?? null,
    msrcKbArticles: Array.from(new Set([...(existing?.msrcKbArticles ?? []), ...(msrc?.kbArticles ?? [])])),
    msrcFixedBuilds: Array.from(new Set([...(existing?.msrcFixedBuilds ?? []), ...(msrc?.fixedBuilds ?? [])])),
    ssvcDecision: mitre?.ssvcDecision ?? cvenow?.ssvcDecision ?? existing?.ssvcDecision ?? null,
    publicExploitCount: Math.max(sc?.publicExploitCount ?? 0, existing?.publicExploitCount ?? 0),
    nucleiTemplateCount: Math.max(sc?.nucleiTemplates.length ?? 0, existing?.nucleiTemplateCount ?? 0),
    nucleiTemplates: (sc?.nucleiTemplates.length ? sc.nucleiTemplates : existing?.nucleiTemplates) ?? [],
    cwes,
    consensusStatus,
    severityDisagreements: consensusStatus === 'divergent_severity' ? sevEntries : [],
    publishedAt: nvd?.publishedAt ?? mitre?.publishedAt ?? cvenow?.publishedAt ?? existing?.publishedAt ?? null,
    modifiedAt: nvd?.modifiedAt ?? mitre?.modifiedAt ?? cvenow?.modifiedAt ?? existing?.modifiedAt ?? null,
    cveNow: cveNowMerged,
    pwnWatchIncidents: pwnWatchRefs.length > 0 ? pwnWatchRefs : existing?.pwnWatchIncidents ?? [],
    sources,
  };

  store.upsertCve(merged);
  return {
    cve: merged,
    blastRadius: store.getEstateBlastRadius(merged.cveId),
  };
}

export async function evaluateStack(
  store: IronbarkStore,
  components: NormalizedComponent[],
  opts: { live?: boolean; fetchFn?: FetchLike } = {},
): Promise<StackEvaluationResult> {
  const evidence = loadStackEvidence(store, components);
  const { checkedDatabases, missingByPurl, advisoriesByPurl, cveNowMetaByCve, scMetaByCve } = evidence;
  let liveKev: Map<string, KevEntry> | undefined;

  // Run live package discovery and enrichment before deriving verdicts.
  if (opts.live && components.length > 0) {
    // Recheck only legacy observations for packages explicitly selected for a live scan.
    const queries = Array.from(new Map([...evidence.rechecks.values(), ...components].map(c => [c.purl, c])).values());
    const [osvRes, cveNowRes, scRes, kevRes, incidentsRes] = await Promise.allSettled([
      queryOsvBatch(queries, { store, fetchFn: opts.fetchFn }),
      checkCveNowPackages(queries, { store, fetchFn: opts.fetchFn }),
      querySecurityContextStack(queries, { store, fetchFn: opts.fetchFn }),
      loadKevMap({ store, fetchFn: opts.fetchFn }),
      syncPwnWatchIncidents(store, { fetchFn: opts.fetchFn, maxItems: 80 }),
    ]);

    const kevMap = kevRes.status === 'fulfilled' ? kevRes.value : new Map<string, KevEntry>();
    liveKev = kevMap;
    missingByPurl.clear();
    checkedDatabases.clear();
    if (kevMap.size) checkedDatabases.add('cisa-kev');
    if (incidentsRes.status === 'fulfilled' && incidentsRes.value > 0) checkedDatabases.add('pwnwatch');
    const completed = new Map<string, DatabaseId[]>();
    for (const comp of queries) {
      const missing: DatabaseId[] = [];
      const coverage = (source: DatabaseId, covered: boolean) => {
        if (covered) checkedDatabases.add(source);
        else missing.push(source);
      };
      coverage('osv', osvRes.status === 'fulfilled' && osvRes.value.covered.has(comp.purl) &&
        !osvRes.value.incompleteDetails.has(comp.purl));
      if (toCveNowEcosystem(comp.ecosystem)) {
        coverage('cvenow', cveNowRes.status === 'fulfilled' && cveNowRes.value.covered.has(comp.purl));
      }
      if (toSecurityContextEcosystem(comp.ecosystem)) {
        coverage('securitycontext', scRes.status === 'fulfilled' && scRes.value.covered.has(comp.purl));
      }
      if (missing.length) missingByPurl.set(comp.purl, missing);
      completed.set(comp.purl, packageSources(comp.ecosystem).filter(source => !missing.includes(source)));
    }

    const mergeAdvMap = (sourceMap: Map<string, PackageAdvisory[]>) => {
      for (const [purl, list] of sourceMap.entries()) {
        const cur = advisoriesByPurl.get(purl) ?? [];
        for (const adv of list) {
          store.upsertPackageAdvisory(adv);
          cur.push(adv);
        }
        advisoriesByPurl.set(purl, cur);
      }
    };

    const discoveredCves = new Set<string>();
    if (osvRes.status === 'fulfilled') {
      mergeAdvMap(osvRes.value.advisoriesByPurl);
      for (const c of osvRes.value.cvesDiscovered) discoveredCves.add(c);
    }
    if (cveNowRes.status === 'fulfilled') {
      mergeAdvMap(cveNowRes.value.advisoriesByPurl);
      for (const c of cveNowRes.value.cvesDiscovered) discoveredCves.add(c);
      for (const [k, v] of cveNowRes.value.enrichmentByCve.entries()) cveNowMetaByCve.set(k, v);
    }
    if (scRes.status === 'fulfilled') {
      mergeAdvMap(scRes.value.advisoriesByPurl);
      for (const c of scRes.value.cvesDiscovered) discoveredCves.add(c);
      for (const [k, v] of scRes.value.scMetaByCve.entries()) scMetaByCve.set(k, v);
    }

    store.saveCoverage(completed, new Date().toISOString());
    for (const comp of evidence.rechecks.values()) {
      if (!missingByPurl.has(comp.purl)) store.finishAdvisoryRecheck(comp);
    }
    // Apply recovered ranges to every requested version in this scan.
    if (evidence.rechecks.size) {
      const recovered = loadStackEvidence(store, components);
      for (const comp of components) {
        const live = (advisoriesByPurl.get(comp.purl) ?? []).filter(a => a.source !== 'legacy-cache');
        advisoriesByPurl.set(comp.purl, [...(recovered.advisoriesByPurl.get(comp.purl) ?? []), ...live]);
      }
      const requested = new Set(components.map(c => c.purl));
      for (const purl of missingByPurl.keys()) if (!requested.has(purl)) missingByPurl.delete(purl);
    }

    // Collect local matched CVEs too
    for (const advList of advisoriesByPurl.values()) {
      for (const adv of advList) {
        if (adv.cveId) discoveredCves.add(adv.cveId.toUpperCase());
      }
    }

    // Batch enrich discovered CVEs (EPSS + MSRC + KEV + full correlate for top CVEs)
    const cveList = Array.from(discoveredCves).slice(0, 25);
    if (cveList.length > 0) {
      await fetchEpssScores(cveList, { store, fetchFn: opts.fetchFn }).catch(() => null);
      await Promise.allSettled(
        cveList.slice(0, 12).map((cveId) => correlateCve(store, cveId, { live: true, fetchFn: opts.fetchFn, kevMap })),
      );
    }
  }

  return summarizeStack(store, components, evidence, Boolean(opts.live), liveKev);
}

export async function ingestSbomIntoEstate(
  store: IronbarkStore,
  parsed: ParsedSbomInput,
  opts: {
    repository?: string;
    platform?: 'github' | 'azure-devops' | 'upload';
    sourceType?: IngestedSbom['sourceType'];
    assetId?: string | null;
    asset?: RuntimeAsset;
    live?: boolean;
    fetchFn?: FetchLike;
  } = {},
): Promise<{
  sbom: IngestedSbom;
  repository: RepositoryRecord | null;
  evaluation: StackEvaluationResult;
}> {
  const evaluation = await evaluateStack(store, parsed.components, { live: opts.live, fetchFn: opts.fetchFn });
  if (opts.live && !evaluation.complete) throw new IncompleteScan(evaluation);
  const now = new Date().toISOString();
  const sbomId = `sbom-${randomUUID()}`;

  let repoRecord: RepositoryRecord | null = null;
  if (opts.repository) {
    const cleanFull = opts.repository.trim().replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '');
    const parts = cleanFull.split('/').filter(Boolean);
    const owner = parts.length >= 2 ? parts[0]! : 'local';
    const name = parts.length >= 2 ? parts.slice(1).join('/') : cleanFull;
    const platform = opts.platform ?? 'upload';
    const repoId = `${platform}:${owner}/${name}`;
    const existing = store.getRepository(repoId);

    const baseRepo: RepositoryRecord = existing ?? {
      id: repoId,
      platform,
      owner,
      name,
      fullName: `${owner}/${name}`,
      url: platform === 'github' ? `https://github.com/${owner}/${name}` : null,
      defaultBranch: 'main',
      visibility: 'private',
      primaryLanguage: parsed.components[0]?.ecosystem === 'nuget' ? 'C#' : null,
      stars: 0,
      defenderPosture: {
        connectorConfigured: false,
        msdoEnabled: false,
        codeScanningAlerts: 0,
        secretScanningAlerts: 0,
        dependabotAlerts: 0,
        iacMisconfigurations: 0,
        sarifTools: [],
      },
      riskScore: 0,
      worstSeverity: 'none',
      cheapestAttackPath: null,
      latestSbomId: sbomId,
      componentCount: parsed.components.length,
      affectedComponentCount: 0,
      kevCount: 0,
      lastScannedAt: now,
      syntheticDemo: false,
    };

    const linkedAssets = store.hasInternetFacingAsset(repoId);
    repoRecord = applyRiskToRepository({ ...baseRepo, latestSbomId: sbomId, lastScannedAt: now, syntheticDemo: false }, evaluation.items, linkedAssets);

  }

  let worst: Severity = 'none';
  for (const item of evaluation.items) {
    if (item.status === 'affected') worst = maxSeverity(worst, item.worstSeverity);
  }

  const sbom: IngestedSbom = {
    id: sbomId,
    repoId: repoRecord?.id ?? null,
    assetId: opts.asset?.id ?? opts.assetId ?? null,
    sourceType: opts.sourceType ?? (parsed.format === 'spdx-2.2-ms' ? 'ms-sbom-tool' : parsed.format === 'spdx-github' ? 'github-dependency-graph' : 'manual-upload'),
    format: parsed.format,
    toolName: parsed.toolName ?? null,
    documentName: parsed.documentName ?? opts.repository ?? null,
    componentCount: parsed.components.length,
    affectedCount: evaluation.summary.affected,
    kevCount: evaluation.summary.knownExploited,
    worstSeverity: worst,
    ingestedAt: now,
  };

  const asset = opts.asset ? applyRiskToAsset(opts.asset, evaluation.items) : undefined;
  store.insertSbom(sbom, parsed.components, { repository: repoRecord, asset });
  return { sbom, repository: repoRecord, evaluation };
}

export async function recomputeEstateScores(store: IronbarkStore): Promise<void> {
  for (const table of ['runtime_assets', 'repositories'] as const) {
    let processed = 0;
    for (const id of store.ownerIds(table)) {
      store.refreshActiveOwner(table, id);
      if (++processed % 32 === 0) await new Promise<void>(resolve => setImmediate(resolve));
    }
  }
}
