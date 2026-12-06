import type { IronbarkStore } from '../db/database.js';
import { buildPurl, toCveNowEcosystem, toSecurityContextEcosystem } from '../sbom/purl.js';
import { pickHighestFixedVersion, isVersionInRange } from '../sbom/version.js';
import {
  maxSeverity,
  SEVERITY_RANK,
  type CorrelatedCve,
  type DatabaseId,
  type EvidenceSource,
  type NormalizedComponent,
  type PackageAdvisory,
  type Severity,
  type StackAdvisoryMatch,
  type StackEvaluationResult,
  type StackPackageResult,
} from '../types.js';
import type { KevEntry } from './providers/kev.js';

export function normalizeAdvisoryId(id: string): string {
  const trimmed = id.trim();
  if (/^ghsa-/i.test(trimmed)) {
    return `GHSA-${trimmed.slice(5).toLowerCase()}`;
  }
  if (/^cve-/i.test(trimmed)) {
    return trimmed.toUpperCase();
  }
  return trimmed.toUpperCase();
}

export function packageSources(ecosystem: string): DatabaseId[] {
  const sources: DatabaseId[] = ['osv'];
  if (toCveNowEcosystem(ecosystem)) sources.push('cvenow');
  if (toSecurityContextEcosystem(ecosystem)) sources.push('securitycontext');
  return sources;
}

export function loadStackEvidence(store: IronbarkStore, components: NormalizedComponent[]) {
  const checkedDatabases = new Set<DatabaseId>();
  const missingByPurl = new Map<string, DatabaseId[]>();

  const advisoriesByPurl = new Map<string, PackageAdvisory[]>();

  // Reuse package lookups across versions in the same inventory.
  const rechecks = new Map<string, NormalizedComponent>();
  const localAdvsByPkg = new Map<string, PackageAdvisory[]>();
  for (const comp of components) {
    const pkgKey = `${comp.ecosystem}:${comp.canonicalName}`;
    let localAdvs = localAdvsByPkg.get(pkgKey);
    if (!localAdvs) {
      localAdvs = store.findAdvisoriesForPackage(comp.ecosystem, comp.name);
      localAdvsByPkg.set(pkgKey, localAdvs);
      for (const version of store.pendingAdvisoryVersions(comp.ecosystem, comp.canonicalName)) {
        const purl = buildPurl({ ecosystem: comp.ecosystem, name: comp.canonicalName, version });
        rechecks.set(purl, { ...comp, purl, version, defenderFindings: undefined });
      }
    }
    const coverage = store.cachedCoverage(comp.purl);
    for (const source of coverage?.checked ?? []) checkedDatabases.add(source);
    const missing = packageSources(comp.ecosystem).filter(source => !coverage?.checked.includes(source));
    if (missing.length) missingByPurl.set(comp.purl, missing);
    const matching = localAdvs.filter(
      (adv) => adv.ranges.length === 0 || adv.ranges.some((rng) => isVersionInRange(comp.version, rng)),
    );
    for (const finding of comp.defenderFindings ?? []) {
      matching.push({
        advisoryId: finding.cveId, cveId: finding.cveId, aliases: [], source: 'defender-xdr',
        ecosystem: comp.ecosystem, packageName: comp.name, canonicalName: comp.canonicalName,
        title: finding.cveId, severity: finding.severity, cvssScore: null,
        ranges: [`= ${comp.version}`], fixedVersions: [], malicious: false, publishedAt: null, url: null,
      });
    }
    if (matching.length > 0) {
      for (const adv of matching) if (adv.source !== 'defender-xdr' && adv.source !== 'legacy-cache') checkedDatabases.add(adv.source);
      advisoriesByPurl.set(comp.purl, matching);
    }
  }

  const cveNowMetaByCve = new Map<string, { exposure: string | null; critical: boolean; kev: boolean; publicExploit: boolean; url?: string }>();
  const scMetaByCve = new Map<string, { publicExploitCount: number; nucleiTemplateCount: number; vulncheckKev: boolean }>();

  return { rechecks, checkedDatabases, missingByPurl, advisoriesByPurl, localAdvsByPkg, cveNowMetaByCve, scMetaByCve };
}

export function evaluateCachedStack(store: IronbarkStore, components: NormalizedComponent[]) {
  return summarizeStack(store, components, loadStackEvidence(store, components), false);
}

export function summarizeStack(store: IronbarkStore, components: NormalizedComponent[],
  evidence: ReturnType<typeof loadStackEvidence>, live: boolean, liveKev?: Map<string, KevEntry>): StackEvaluationResult {
  const { checkedDatabases, missingByPurl, advisoriesByPurl, localAdvsByPkg, cveNowMetaByCve, scMetaByCve } = evidence;
  // Reuse CVE and incident lookups across packages.
  const kevCache = new Map<string, boolean>();
  const cveCache = new Map<string, CorrelatedCve | null>();
  const incidentsCache = new Map<string, ReturnType<IronbarkStore['findIncidentsForCve']>>();
  const getCachedCve = (id: string) => {
    if (!cveCache.has(id)) cveCache.set(id, store.getCve(id));
    return cveCache.get(id) ?? null;
  };
  const getCachedIncidents = (id: string) => {
    let list = incidentsCache.get(id);
    if (!list) {
      list = store.findIncidentsForCve(id);
      incidentsCache.set(id, list);
    }
    return list;
  };

  const results: StackPackageResult[] = [];
  for (const comp of components) {
    const rawAdvs = advisoriesByPurl.get(comp.purl) ?? [];
    if ((!comp.version || comp.version === '0.0.0') && !comp.defenderFindings?.length) {
      results.push({
        input: comp.purl,
        purl: comp.purl,
        ecosystem: comp.ecosystem,
        name: comp.name,
        version: comp.version || 'unpinned',
        scope: comp.scope,
        relationship: comp.relationship,
        status: 'undetermined',
        worstSeverity: 'none',
        seen: 'none',
        fixedVersion: null,
        malicious: false,
        advisories: [],
        undeterminedReason: 'Package version is missing or unpinned.',
      });
      continue;
    }

    const grouped = new Map<
      string,
      {
        advisoryId: string;
        cveId: string | null;
        title: string;
        severity: Severity;
        cvssScore: number | null;
        ranges: Set<string>;
        fixedVersions: Set<string>;
        sources: Set<EvidenceSource>;
        severities: Set<Severity>;
        malicious: boolean;
      }
    >();

    for (const adv of rawAdvs) {
      const cveKey = adv.cveId?.toUpperCase() ?? null;
      const groupKey = cveKey ?? normalizeAdvisoryId(adv.advisoryId);
      let entry = grouped.get(groupKey);
      if (!entry) {
        entry = {
          advisoryId: normalizeAdvisoryId(adv.advisoryId),
          cveId: cveKey,
          title: adv.title,
          severity: adv.severity,
          cvssScore: adv.cvssScore,
          ranges: new Set(adv.ranges),
          fixedVersions: new Set(adv.fixedVersions),
          sources: new Set([adv.source]),
          severities: new Set(adv.severity !== 'none' ? [adv.severity] : []),
          malicious: adv.malicious,
        };
        grouped.set(groupKey, entry);
      } else {
        entry.sources.add(adv.source);
        if (adv.severity !== 'none') entry.severities.add(adv.severity);
        entry.severity = maxSeverity(entry.severity, adv.severity);
        if (entry.cvssScore === null && adv.cvssScore !== null) entry.cvssScore = adv.cvssScore;
        for (const r of adv.ranges) entry.ranges.add(r);
        for (const f of adv.fixedVersions) entry.fixedVersions.add(f);
        if (adv.malicious) entry.malicious = true;
      }
    }

    const matches: StackAdvisoryMatch[] = [];
    const allFixes: string[] = [];
    let worst: Severity = 'none';
    let isMalicious = false;

    for (const g of grouped.values()) {
      const cveRecord = g.cveId ? getCachedCve(g.cveId) : null;
      const pwnIncidents = g.cveId ? getCachedIncidents(g.cveId) : [];
      const cveNowMeta = g.cveId ? cveNowMetaByCve.get(g.cveId) : undefined;
      const scMeta = g.cveId ? scMetaByCve.get(g.cveId) : undefined;

      const fixedList =
        g.fixedVersions.size > 0
          ? Array.from(g.fixedVersions)
          : Array.from(new Set([...(cveRecord?.msrcFixedBuilds ?? []), ...(cveRecord?.cveNow?.fixedIn ?? [])]));
      for (const f of fixedList) allFixes.push(f);

      const finalSeverity = cveRecord ? maxSeverity(g.severity, cveRecord.severity) : g.severity;
      worst = maxSeverity(worst, finalSeverity);
      if (g.malicious) isMalicious = true;

      if (g.cveId && !kevCache.has(g.cveId)) {
        kevCache.set(g.cveId, liveKev?.size ? liveKev.has(g.cveId) : store.hasKevMember(g.cveId));
      }
      const cisaKev = Boolean(cveRecord?.cisaKev || cveNowMeta?.kev || (g.cveId && kevCache.get(g.cveId)));
      const pwnLive = pwnIncidents.some((i) => i.source === 'pwnwatch' && i.status === 'live');
      const sourceList = Array.from(
        new Set([...g.sources, ...(cveRecord?.sources.filter((s) => s.status === 'matched').map((s) => s.source) ?? [])]),
      );

      matches.push({
        advisoryId: g.advisoryId,
        cveId: g.cveId,
        title: cveRecord?.title ?? g.title,
        severity: finalSeverity,
        cvssScore: cveRecord?.cvssScore ?? g.cvssScore,
        epssScore: cveRecord?.epssScore ?? null,
        cisaKev,
        msrcExploitability: cveRecord?.msrcExploitability ?? null,
        msrcKbArticles: cveRecord?.msrcKbArticles ?? [],
        ssvcDecision: cveRecord?.ssvcDecision ?? null,
        cveNowExposure: cveRecord?.cveNow?.exposure ?? cveNowMeta?.exposure ?? null,
        cveNowCritical: Boolean(cveRecord?.cveNow?.criticalValue || cveNowMeta?.critical),
        pwnWatchLive: pwnLive,
        pwnWatchSlugs: pwnIncidents.filter((i) => i.source === 'pwnwatch').map((i) => i.slug),
        publicExploitCount: Math.max(cveRecord?.publicExploitCount ?? 0, scMeta?.publicExploitCount ?? 0),
        nucleiTemplateCount: Math.max(cveRecord?.nucleiTemplateCount ?? 0, scMeta?.nucleiTemplateCount ?? 0),
        fixedVersions: fixedList,
        matchedRange: Array.from(g.ranges)[0] ?? null,
        sources: sourceList,
        consensusStatus: cveRecord?.consensusStatus ?? (g.severities.size > 1 ? 'divergent_severity' : g.sources.size > 1 ? 'consensus' : 'single_source'),
        malicious: g.malicious,
      });
    }

    matches.sort((a, b) => {
      if (a.cisaKev !== b.cisaKev) return a.cisaKev ? -1 : 1;
      if (a.pwnWatchLive !== b.pwnWatchLive) return a.pwnWatchLive ? -1 : 1;
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    });

    const isAffected = matches.length > 0;
    const missing = missingByPurl.get(comp.purl);
    for (const match of matches) for (const source of match.sources) if (source !== 'defender-xdr' && source !== 'legacy-cache') checkedDatabases.add(source);
    const pkgKey = `${comp.ecosystem}:${comp.canonicalName}`;
    results.push({
      input: comp.purl,
      purl: comp.purl,
      ecosystem: comp.ecosystem,
      name: comp.name,
      version: comp.version,
      scope: comp.scope,
      relationship: comp.relationship,
      status: isAffected ? 'affected' : missing ? 'undetermined' : 'clean',
      incompleteSources: missing,
      undeterminedReason: missing && !isAffected ? `Incomplete checks: ${missing.join(', ')}` : undefined,
      worstSeverity: worst,
      seen: isAffected ? 'version' : (localAdvsByPkg.get(pkgKey)?.length ?? 0) > 0 ? 'package' : 'none',
      fixedVersion: pickHighestFixedVersion(allFixes),
      malicious: isMalicious,
      advisories: matches,
    });
  }

  results.sort((a, b) => {
    const statusOrder = { affected: 0, undetermined: 1, clean: 2 };
    const stDiff = statusOrder[a.status] - statusOrder[b.status];
    if (stDiff !== 0) return stDiff;
    const kevA = a.advisories.some((m) => m.cisaKev) ? 1 : 0;
    const kevB = b.advisories.some((m) => m.cisaKev) ? 1 : 0;
    if (kevA !== kevB) return kevB - kevA;
    return SEVERITY_RANK[b.worstSeverity] - SEVERITY_RANK[a.worstSeverity];
  });

  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  let affected = 0;
  let clean = 0;
  let undetermined = 0;
  let knownExploited = 0;
  let pwnWatchLiveMatches = 0;
  let publicExploit = 0;
  let malicious = 0;

  for (const r of results) {
    if (r.status === 'affected') {
      affected += 1;
      bySeverity[r.worstSeverity] += 1;
      if (r.advisories.some((a) => a.cisaKev)) knownExploited += 1;
      if (r.advisories.some((a) => a.pwnWatchLive)) pwnWatchLiveMatches += 1;
      if (r.advisories.some((a) => a.publicExploitCount > 0)) publicExploit += 1;
      if (r.malicious) malicious += 1;
    } else if (r.status === 'clean') {
      clean += 1;
    } else {
      undetermined += 1;
    }
  }

  return {
    summary: {
      packages: results.length,
      affected,
      clean,
      undetermined,
      knownExploited,
      pwnWatchLiveMatches,
      publicExploit,
      malicious,
      bySeverity,
    },
    items: results,
    checkedDatabases: Array.from(checkedDatabases),
    complete: missingByPurl.size === 0 && undetermined === 0,
    kevAvailable: components.length === 0 || (live ? Boolean(liveKev?.size) : store.hasKevCatalog()),
    mode: live ? 'live' : 'cached',
    evaluatedAt: new Date().toISOString(),
  };
}
