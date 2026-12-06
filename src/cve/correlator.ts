import { randomUUID } from 'node:crypto';
import type { IronbarkStore } from '../db/database.js';
import {
  ALL_DATABASES,
  maxSeverity,
  normalizeRepoSlug,
  SEVERITIES,
  SEVERITY_RANK,
  type CorrelatedCve,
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
import { checkCveNowPackages, fetchCveNowEntry } from './providers/cvenow.js';
import { fetchEpssScores, type EpssScore } from './providers/epss.js';
import { fetchGhsaByCve } from './providers/ghsa.js';
import { loadKevMap, lookupCisaKev, type KevEntry } from './providers/kev.js';
import { fetchMitreCve } from './providers/mitre.js';
import { fetchMsrcCve } from './providers/msrc.js';
import { fetchNvdCve } from './providers/nvd.js';
import { fetchOsvVuln, queryOsvBatch } from './providers/osv.js';
import { syncPwnWatchIncidents } from './providers/pwnwatch.js';
import { fetchSecurityContextCve, querySecurityContextStack } from './providers/securitycontext.js';
import { applyRiskToAsset, applyRiskToRepository, severityFromCvss } from './risk.js';
import { loadStackEvidence, normalizeAdvisoryId, packageSources, summarizeStack } from './stack-result.js';

export class CveCacheMiss extends Error {}
export class IncompleteScan extends Error {
  constructor(readonly evaluation: StackEvaluationResult) {
    super('Incomplete live scan. The active snapshot was preserved.');
  }
}

type EpssBatchResult = { scores: Map<string, EpssScore>; provenanceByCve: Map<string, SourceProvenance> };

export async function correlateCve(
  store: IronbarkStore,
  rawCveId: string,
  opts: {
    live?: boolean;
    fetchFn?: FetchLike;
    refreshIncidents?: boolean;
    kevMap?: Map<string, KevEntry>;
    epss?: EpssBatchResult;
  } = {},
): Promise<{
  cve: CorrelatedCve;
  blastRadius: ReturnType<IronbarkStore['getEstateBlastRadius']>;
}> {
  const requestedId = normalizeAdvisoryId(rawCveId);
  const existing = store.getCve(requestedId);

  if (!opts.live) {
    if (!existing) throw new CveCacheMiss(`No cached record for ${requestedId}`);
    return { cve: existing, blastRadius: store.getEstateBlastRadius(existing.cveId) };
  }

  const cveId = existing?.cveId ?? requestedId;
  const isCve = cveId.startsWith('CVE-');
  const providerOpts = { store, fetchFn: opts.fetchFn };

  const [msrcRes, cveNowRes, scRes, osvRes, ghsaRes, nvdRes, mitreRes, kevRes, epssRes] = await Promise.allSettled([
    isCve ? fetchMsrcCve(cveId, providerOpts) : Promise.resolve(null),
    fetchCveNowEntry(cveId, providerOpts),
    isCve ? fetchSecurityContextCve(cveId, providerOpts) : Promise.resolve(null),
    fetchOsvVuln(cveId, providerOpts),
    isCve ? fetchGhsaByCve(cveId, providerOpts) : Promise.resolve(null),
    isCve ? fetchNvdCve(cveId, providerOpts) : Promise.resolve(null),
    isCve ? fetchMitreCve(cveId, providerOpts) : Promise.resolve(null),
    isCve ? lookupCisaKev(cveId, { ...providerOpts, kevMap: opts.kevMap }) : Promise.resolve(null),
    opts.epss
      ? Promise.resolve(opts.epss)
      : isCve
        ? fetchEpssScores([cveId], providerOpts)
        : Promise.resolve(null),
    opts.refreshIncidents ? syncPwnWatchIncidents(store, { fetchFn: opts.fetchFn, maxItems: 100 }) : Promise.resolve(0),
  ]);

  const pwnWatchRefs: PwnWatchIncidentRef[] = store
    .findIncidentsForCve(cveId)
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

  const msrc = msrcRes.status === 'fulfilled' ? msrcRes.value : null;
  const cvenow = cveNowRes.status === 'fulfilled' ? cveNowRes.value : null;
  const sc = scRes.status === 'fulfilled' ? scRes.value : null;
  const osv = osvRes.status === 'fulfilled' ? osvRes.value : null;
  const ghsa = ghsaRes.status === 'fulfilled' ? ghsaRes.value : null;
  const nvd = nvdRes.status === 'fulfilled' ? nvdRes.value : null;
  const mitre = mitreRes.status === 'fulfilled' ? mitreRes.value : null;
  const kev = kevRes.status === 'fulfilled' ? kevRes.value : null;
  const epssMap = epssRes.status === 'fulfilled' ? epssRes.value : null;

  const provenanceMap = new Map<DatabaseId, SourceProvenance>();
  for (const prev of existing?.sources ?? []) provenanceMap.set(prev.source, prev);

  for (const item of [
    msrc?.provenance,
    cvenow?.provenance,
    sc?.provenance,
    osv?.provenance,
    ghsa?.provenance,
    nvd?.provenance,
    mitre?.provenance,
    kev?.provenance,
    epssMap?.provenanceByCve.get(cveId),
  ]) {
    if (item && (item.status === 'matched' || !provenanceMap.has(item.source))) {
      provenanceMap.set(item.source, item);
    }
  }

  const now = new Date().toISOString();
  if (pwnWatchRefs.length > 0) {
    const primary = pwnWatchRefs[0]!;
    provenanceMap.set('pwnwatch', {
      source: 'pwnwatch',
      status: 'matched',
      fetchedAt: now,
      url: primary.url,
      advisoryId: primary.slug,
      severity: primary.severity,
      summary: primary.title,
      fixedVersions: primary.fixedVersions,
    });
  } else if (!provenanceMap.has('pwnwatch')) {
    provenanceMap.set('pwnwatch', { source: 'pwnwatch', status: 'not_found', fetchedAt: now });
  }

  const sources = ALL_DATABASES.map(
    (id) => provenanceMap.get(id) ?? { source: id, status: 'skipped' as const, fetchedAt: now },
  );

  const aliases = Array.from(
    new Set(
      [...(existing?.aliases ?? []), ...(cvenow?.aliases ?? []), ...(osv?.aliases ?? []), ...(ghsa?.ghsaIds ?? [])]
        .map((a) => a.trim())
        .filter(Boolean)
        .map(normalizeAdvisoryId),
    ),
  ).filter((a) => a.toUpperCase() !== cveId.toUpperCase());

  const cvssScore =
    nvd?.provenance.cvssScore ??
    msrc?.provenance.cvssScore ??
    cvenow?.provenance.cvssScore ??
    ghsa?.provenance.cvssScore ??
    mitre?.provenance.cvssScore ??
    sc?.provenance.cvssScore ??
    existing?.cvssScore ??
    null;

  const cvssVector =
    nvd?.provenance.cvssVector ??
    msrc?.provenance.cvssVector ??
    cvenow?.provenance.cvssVector ??
    ghsa?.provenance.cvssVector ??
    mitre?.provenance.cvssVector ??
    existing?.cvssVector ??
    null;

  const epssEntry = epssMap?.scores.get(cveId);
  const cisaKev = Boolean(kev?.entry) || Boolean(existing?.cisaKev);

  const sevEntries = sources
    .filter((s) => s.status === 'matched' && s.severity && s.severity !== 'none')
    .map((s) => ({ source: s.source, severity: s.severity!, cvssScore: s.cvssScore }));
  const uniqueSevs = new Set(sevEntries.map((e) => e.severity));
  const consensusStatus: CorrelatedCve['consensusStatus'] =
    sevEntries.length > 1 ? (uniqueSevs.size > 1 ? 'divergent_severity' : 'consensus') : 'single_source';

  let canonicalSeverity: Severity = existing?.severity ?? 'none';
  for (const e of sevEntries) canonicalSeverity = maxSeverity(canonicalSeverity, e.severity);
  if (canonicalSeverity === 'none' && cvssScore !== null) canonicalSeverity = severityFromCvss(cvssScore);
  if (cisaKev && SEVERITY_RANK[canonicalSeverity] < SEVERITY_RANK.high) canonicalSeverity = 'high';

  const merged: CorrelatedCve = {
    cveId,
    aliases,
    title: msrc?.title ?? mitre?.title ?? cvenow?.title ?? ghsa?.title ?? existing?.title ?? `${cveId} Vulnerability Record`,
    description:
      nvd?.description ??
      mitre?.description ??
      msrc?.description ??
      ghsa?.description ??
      existing?.description ??
      'No description retrieved from vulnerability databases.',
    severity: canonicalSeverity,
    cvssScore,
    cvssVector,
    epssScore: epssEntry?.epss ?? sc?.epssScore ?? existing?.epssScore ?? null,
    epssPercentile: epssEntry?.percentile ?? sc?.epssPercentile ?? existing?.epssPercentile ?? null,
    cisaKev,
    cisaKevDateAdded: kev?.entry?.dateAdded ?? existing?.cisaKevDateAdded ?? null,
    cisaKevDueDate: kev?.entry?.dueDate ?? existing?.cisaKevDueDate ?? null,
    cisaRansomwareUse: kev?.entry?.ransomwareUse ?? existing?.cisaRansomwareUse ?? null,
    vulncheckKev: Boolean(sc?.vulncheckKev) || Boolean(existing?.vulncheckKev),
    msrcExploitability: msrc?.provenance.exploitability ?? existing?.msrcExploitability ?? null,
    msrcSeverity: msrc?.msrcSeverity ?? existing?.msrcSeverity ?? null,
    msrcImpact: msrc?.impact ?? existing?.msrcImpact ?? null,
    msrcKbArticles: Array.from(new Set([...(existing?.msrcKbArticles ?? []), ...(msrc?.provenance.kbArticles ?? [])])),
    msrcFixedBuilds: Array.from(new Set([...(existing?.msrcFixedBuilds ?? []), ...(msrc?.provenance.fixedVersions ?? [])])),
    ssvcDecision: mitre?.provenance.ssvcDecision ?? cvenow?.provenance.ssvcDecision ?? existing?.ssvcDecision ?? null,
    publicExploitCount: Math.max(sc?.publicExploitCount ?? 0, existing?.publicExploitCount ?? 0),
    nucleiTemplateCount: Math.max(sc?.nucleiTemplates.length ?? 0, existing?.nucleiTemplateCount ?? 0),
    nucleiTemplates: (sc?.nucleiTemplates.length ? sc.nucleiTemplates : existing?.nucleiTemplates) ?? [],
    cwes: Array.from(
      new Set([
        ...(existing?.cwes ?? []),
        ...(msrc?.cwes ?? []),
        ...(nvd?.cwes ?? []),
        ...(mitre?.cwes ?? []),
        ...(ghsa?.cwes ?? []),
        ...(cvenow?.cwes ?? []),
      ]),
    ),
    consensusStatus,
    severityDisagreements: consensusStatus === 'divergent_severity' ? sevEntries : [],
    publishedAt: nvd?.publishedAt ?? mitre?.publishedAt ?? cvenow?.publishedAt ?? existing?.publishedAt ?? null,
    modifiedAt: nvd?.modifiedAt ?? mitre?.modifiedAt ?? cvenow?.modifiedAt ?? existing?.modifiedAt ?? null,
    cveNow: cvenow?.enrichment ?? existing?.cveNow ?? null,
    pwnWatchIncidents: pwnWatchRefs.length > 0 ? pwnWatchRefs : existing?.pwnWatchIncidents ?? [],
    sources,
  };

  store.upsertCve(merged);
  return { cve: merged, blastRadius: store.getEstateBlastRadius(merged.cveId) };
}

export async function evaluateStack(
  store: IronbarkStore,
  components: NormalizedComponent[],
  opts: { live?: boolean; fetchFn?: FetchLike } = {},
): Promise<StackEvaluationResult> {
  const isLive = Boolean(opts.live);
  const evidence = loadStackEvidence(store, components, { skipCoverage: isLive && components.length > 0 });
  const { checkedDatabases, missingByPurl, advisoriesByPurl, cveNowMetaByCve, scMetaByCve } = evidence;
  let liveKev: Map<string, KevEntry> | undefined;
  let liveEpss: Map<string, EpssScore> | undefined;

  if (isLive && components.length > 0) {
    const queries = Array.from(new Map([...evidence.rechecks.values(), ...components].map((c) => [c.purl, c])).values());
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
      const expected = packageSources(comp.ecosystem);
      const missing: DatabaseId[] = [];
      for (const source of expected) {
        const covered =
          source === 'osv'
            ? osvRes.status === 'fulfilled' && osvRes.value.covered.has(comp.purl) && !osvRes.value.incompleteDetails.has(comp.purl)
            : source === 'cvenow'
              ? cveNowRes.status === 'fulfilled' && cveNowRes.value.covered.has(comp.purl)
              : scRes.status === 'fulfilled' && scRes.value.covered.has(comp.purl);
        if (covered) checkedDatabases.add(source);
        else missing.push(source);
      }
      if (missing.length) missingByPurl.set(comp.purl, missing);
      completed.set(
        comp.purl,
        expected.filter((source) => !missing.includes(source)),
      );
    }

    const discoveredCves = new Set<string>();
    const toPersist: PackageAdvisory[] = [];
    const mergeAdvMap = (sourceMap: Map<string, PackageAdvisory[]>) => {
      for (const [purl, list] of sourceMap.entries()) {
        const cur = advisoriesByPurl.get(purl) ?? [];
        for (const adv of list) {
          toPersist.push(adv);
          cur.push(adv);
        }
        advisoriesByPurl.set(purl, cur);
      }
    };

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

    if (toPersist.length > 0) {
      store.transaction(() => {
        for (const adv of toPersist) store.upsertPackageAdvisory(adv);
      });
    }

    store.saveCoverage(completed, new Date().toISOString());
    for (const comp of evidence.rechecks.values()) {
      if (!missingByPurl.has(comp.purl)) store.finishAdvisoryRecheck(comp);
    }

    const requested = new Set(components.map((c) => c.purl));
    if (evidence.rechecks.size) {
      const recovered = loadStackEvidence(store, components, { skipCoverage: true });
      for (const comp of components) {
        const liveAdvs = (advisoriesByPurl.get(comp.purl) ?? []).filter((a) => a.source !== 'legacy-cache');
        advisoriesByPurl.set(comp.purl, [...(recovered.advisoriesByPurl.get(comp.purl) ?? []), ...liveAdvs]);
      }
      for (const purl of missingByPurl.keys()) if (!requested.has(purl)) missingByPurl.delete(purl);
      for (const purl of advisoriesByPurl.keys()) if (!requested.has(purl)) advisoriesByPurl.delete(purl);
    }

    for (const advList of advisoriesByPurl.values()) {
      for (const adv of advList) {
        if (adv.cveId) discoveredCves.add(adv.cveId.toUpperCase());
      }
    }

    const cveList = Array.from(discoveredCves).slice(0, 25);
    if (cveList.length > 0) {
      const epss = await fetchEpssScores(cveList, { store, fetchFn: opts.fetchFn }).catch(() => undefined);
      liveEpss = epss?.scores;
      await Promise.allSettled(
        cveList.slice(0, 12).map((cveId) => correlateCve(store, cveId, { live: true, fetchFn: opts.fetchFn, kevMap, epss })),
      );
    }
  }

  return summarizeStack(store, components, evidence, isLive, liveKev, liveEpss);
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
    const platform = opts.platform ?? 'upload';
    const { owner, name, fullName } = normalizeRepoSlug(cleanFull, platform);
    const repoId = `${platform}:${fullName}`;
    const existing = store.getRepository(repoId);

    const baseRepo: RepositoryRecord = existing ?? {
      id: repoId,
      platform,
      owner,
      name,
      fullName,
      url: platform === 'github' ? `https://github.com/${fullName}` : null,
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

    repoRecord = applyRiskToRepository(
      { ...baseRepo, latestSbomId: sbomId, lastScannedAt: now, syntheticDemo: false },
      evaluation.items,
      store.hasInternetFacingAsset(repoId),
    );
  }

  const worst: Severity = SEVERITIES.find((s) => evaluation.summary.bySeverity[s] > 0) ?? 'none';
  const sbom: IngestedSbom = {
    id: sbomId,
    repoId: repoRecord?.id ?? null,
    assetId: opts.asset?.id ?? opts.assetId ?? null,
    sourceType:
      opts.sourceType ??
      (parsed.format === 'spdx-2.2-ms'
        ? 'ms-sbom-tool'
        : parsed.format === 'spdx-github'
          ? 'github-dependency-graph'
          : 'manual-upload'),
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
      if (++processed % 32 === 0) await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }
}
