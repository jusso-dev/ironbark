import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { applyRiskToAsset, applyRiskToRepository } from '../cve/risk.js';
import { evaluateCachedStack, packageSources } from '../cve/stack-result.js';
import { canonicalizePackageName, normalizeEcosystem } from '../sbom/purl.js';
import { isVersionInRange } from '../sbom/version.js';
import {
  maxSeverity,
  SEVERITY_RANK,
  type ConnectorStatus,
  type CorrelatedCve,
  type DatabaseId,
  type EscalationEvent,
  type IngestedSbom,
  type LiveIncident,
  type NormalizedComponent,
  type PackageAdvisory,
  type RepositoryRecord,
  type RuntimeAsset,
  type Severity,
  type VerdictStatus,
} from '../shared/types.js';

function sanitizeFtsQuery(raw: string): string {
  const tokens = raw
    .trim()
    .split(/\s+/)
    .map((t) => t.replace(/["*\x00-\x1f]/g, '').trim())
    .filter(Boolean);
  return tokens.length === 0 ? '' : tokens.map((t) => `"${t}"*`).join(' AND ');
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function hasPackageCoverage(ecosystem: string, version: string, evidence: string | null): boolean {
  if (!evidence || !version || version === '0.0.0') return false;
  const checked = safeJsonParse<DatabaseId[]>(evidence, []);
  return packageSources(ecosystem).every((source) => checked.includes(source));
}

function clampLimit(raw: number | undefined, fallback: number, max: number): number {
  if (raw === undefined || !Number.isFinite(raw)) return fallback;
  return Math.min(Math.max(Math.trunc(raw), 1), max);
}

function buildWhere(conditions: Array<[boolean | string | undefined, string, ...SQLInputValue[]]>): {
  where: string;
  params: SQLInputValue[];
} {
  const clauses: string[] = [];
  const params: SQLInputValue[] = [];
  for (const [cond, clause, ...vals] of conditions) {
    if (!cond) continue;
    clauses.push(clause);
    params.push(...vals);
  }
  return { where: clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '', params };
}

const ACTIVE_SBOMS_SUBQUERY = `(
  SELECT latest_sbom_id FROM repositories WHERE latest_sbom_id IS NOT NULL
  UNION
  SELECT id FROM (
    SELECT id, ROW_NUMBER() OVER (PARTITION BY asset_id ORDER BY ingested_at DESC, rowid DESC) AS rn
    FROM sboms
    WHERE asset_id IS NOT NULL
  ) WHERE rn = 1
  UNION
  SELECT id FROM sboms WHERE repo_id IS NULL AND asset_id IS NULL
)`;

export function openDatabase(dbPath?: string): DatabaseSync {
  const target = dbPath ?? process.env.IRONBARK_DB_PATH ?? './data/ironbark.db';
  if (target !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(target)), { recursive: true });
  }
  const db = new DatabaseSync(target);
  if (target !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA foreign_keys = ON;');
  initSchema(db);
  return db;
}

function initSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      platform TEXT NOT NULL,
      owner TEXT NOT NULL,
      name TEXT NOT NULL,
      full_name TEXT NOT NULL,
      url TEXT,
      default_branch TEXT NOT NULL DEFAULT 'main',
      visibility TEXT NOT NULL DEFAULT 'private',
      primary_language TEXT,
      stars INTEGER NOT NULL DEFAULT 0,
      defender_posture_json TEXT NOT NULL,
      risk_score INTEGER NOT NULL DEFAULT 0,
      worst_severity TEXT NOT NULL DEFAULT 'none',
      cheapest_attack_path TEXT,
      latest_sbom_id TEXT,
      component_count INTEGER NOT NULL DEFAULT 0,
      affected_component_count INTEGER NOT NULL DEFAULT 0,
      kev_count INTEGER NOT NULL DEFAULT 0,
      last_scanned_at TEXT NOT NULL,
      synthetic_demo INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS runtime_assets (
      id TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      name TEXT NOT NULL,
      platform TEXT NOT NULL,
      os_version TEXT,
      exposure TEXT NOT NULL DEFAULT 'internal',
      criticality TEXT NOT NULL DEFAULT 'medium',
      linked_repo_id TEXT,
      image_digest TEXT,
      risk_score INTEGER NOT NULL DEFAULT 0,
      worst_severity TEXT NOT NULL DEFAULT 'none',
      kev_count INTEGER NOT NULL DEFAULT 0,
      component_count INTEGER NOT NULL DEFAULT 0,
      affected_component_count INTEGER NOT NULL DEFAULT 0,
      last_seen_at TEXT NOT NULL,
      synthetic_demo INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_assets_linked_repo ON runtime_assets(linked_repo_id);

    CREATE TABLE IF NOT EXISTS sboms (
      id TEXT PRIMARY KEY,
      repo_id TEXT,
      asset_id TEXT,
      source_type TEXT NOT NULL,
      format TEXT NOT NULL,
      tool_name TEXT,
      document_name TEXT,
      component_count INTEGER NOT NULL DEFAULT 0,
      affected_count INTEGER NOT NULL DEFAULT 0,
      kev_count INTEGER NOT NULL DEFAULT 0,
      worst_severity TEXT NOT NULL DEFAULT 'none',
      ingested_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sboms_asset_latest ON sboms(asset_id, ingested_at DESC);
    CREATE INDEX IF NOT EXISTS idx_sboms_repo_latest ON sboms(repo_id, ingested_at DESC);

    CREATE TABLE IF NOT EXISTS sbom_components (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sbom_id TEXT NOT NULL,
      repo_id TEXT,
      asset_id TEXT,
      purl TEXT NOT NULL,
      cpe TEXT,
      ecosystem TEXT NOT NULL,
      name TEXT NOT NULL,
      canonical_name TEXT NOT NULL,
      version TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'runtime',
      relationship TEXT NOT NULL DEFAULT 'unknown',
      license TEXT,
      FOREIGN KEY (sbom_id) REFERENCES sboms(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_comp_pkg ON sbom_components(ecosystem, canonical_name);
    CREATE INDEX IF NOT EXISTS idx_comp_sbom ON sbom_components(sbom_id);

    CREATE TABLE IF NOT EXISTS cves (
      cve_id TEXT PRIMARY KEY,
      aliases_json TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      severity TEXT NOT NULL,
      cvss_score REAL,
      cvss_vector TEXT,
      epss_score REAL,
      epss_percentile REAL,
      cisa_kev INTEGER NOT NULL DEFAULT 0,
      cisa_kev_date_added TEXT,
      cisa_kev_due_date TEXT,
      cisa_ransomware_use TEXT,
      vulncheck_kev INTEGER NOT NULL DEFAULT 0,
      msrc_exploitability TEXT,
      msrc_severity TEXT,
      msrc_impact TEXT,
      msrc_kb_articles_json TEXT NOT NULL,
      msrc_fixed_builds_json TEXT NOT NULL,
      ssvc_decision TEXT,
      public_exploit_count INTEGER NOT NULL DEFAULT 0,
      nuclei_template_count INTEGER NOT NULL DEFAULT 0,
      nuclei_templates_json TEXT NOT NULL,
      cwes_json TEXT NOT NULL,
      consensus_status TEXT NOT NULL,
      severity_disagreements_json TEXT NOT NULL,
      published_at TEXT,
      modified_at TEXT,
      cvenow_json TEXT,
      pwnwatch_json TEXT NOT NULL,
      sources_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS package_advisories (
      id TEXT PRIMARY KEY,
      advisory_id TEXT NOT NULL,
      cve_id TEXT,
      aliases_json TEXT NOT NULL,
      source TEXT NOT NULL,
      ecosystem TEXT NOT NULL,
      package_name TEXT NOT NULL,
      canonical_name TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      cvss_score REAL,
      ranges_json TEXT NOT NULL,
      fixed_versions_json TEXT NOT NULL,
      malicious INTEGER NOT NULL DEFAULT 0,
      published_at TEXT,
      url TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_pkg_adv_lookup ON package_advisories(ecosystem, canonical_name);
    CREATE INDEX IF NOT EXISTS idx_pkg_adv_cve ON package_advisories(cve_id);

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      slug TEXT NOT NULL,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      status TEXT NOT NULL,
      severity TEXT NOT NULL,
      patch_status TEXT,
      product TEXT,
      cve_ids_json TEXT NOT NULL,
      tags_json TEXT NOT NULL,
      stacks_json TEXT NOT NULL,
      affected_versions_json TEXT NOT NULL,
      fixed_versions_json TEXT NOT NULL,
      summary TEXT NOT NULL,
      url TEXT NOT NULL,
      started_at TEXT,
      updated_at TEXT NOT NULL,
      timeline_json TEXT,
      agent_brief TEXT
    );

    CREATE TABLE IF NOT EXISTS escalations (
      id TEXT PRIMARY KEY,
      cve_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      title TEXT NOT NULL,
      severity TEXT NOT NULL,
      source TEXT NOT NULL,
      occurred_at TEXT NOT NULL,
      url TEXT
    );

    CREATE TABLE IF NOT EXISTS connector_runs (
      connector_id TEXT PRIMARY KEY,
      last_run_at TEXT,
      last_status TEXT NOT NULL,
      last_message TEXT,
      records_synced INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS http_cache (
      cache_key TEXT PRIMARY KEY,
      body TEXT NOT NULL,
      status_code INTEGER NOT NULL,
      etag TEXT,
      fetched_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_http_cache_fetched ON http_cache(fetched_at);

    CREATE TABLE IF NOT EXISTS defender_findings (
      sbom_id TEXT NOT NULL REFERENCES sboms(id) ON DELETE CASCADE,
      purl TEXT NOT NULL,
      cve_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      PRIMARY KEY (sbom_id, purl, cve_id)
    );
    CREATE INDEX IF NOT EXISTS idx_defender_cve ON defender_findings(cve_id);

    CREATE TABLE IF NOT EXISTS scan_coverage (
      purl TEXT PRIMARY KEY,
      checked_json TEXT NOT NULL,
      observed_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS kev_catalog_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS kev_members (cve_id TEXT PRIMARY KEY);

    CREATE VIRTUAL TABLE IF NOT EXISTS search_index USING fts5(
      entity_type UNINDEXED,
      entity_id UNINDEXED,
      title,
      subtitle,
      tokens
    );
  `);
}

interface RepoRow {
  id: string;
  platform: RepositoryRecord['platform'];
  owner: string;
  name: string;
  full_name: string;
  url: string | null;
  default_branch: string;
  visibility: RepositoryRecord['visibility'];
  primary_language: string | null;
  stars: number;
  defender_posture_json: string;
  risk_score: number;
  worst_severity: Severity;
  cheapest_attack_path: string | null;
  latest_sbom_id: string | null;
  component_count: number;
  affected_component_count: number;
  kev_count: number;
  last_scanned_at: string;
  synthetic_demo: number;
}

interface AssetRow {
  id: string;
  source: RuntimeAsset['source'];
  name: string;
  platform: string;
  os_version: string | null;
  exposure: RuntimeAsset['exposure'];
  criticality: RuntimeAsset['criticality'];
  linked_repo_id: string | null;
  image_digest: string | null;
  risk_score: number;
  worst_severity: Severity;
  kev_count: number;
  component_count: number;
  affected_component_count: number;
  last_seen_at: string;
  synthetic_demo: number;
}

interface SbomRow {
  id: string;
  repo_id: string | null;
  asset_id: string | null;
  source_type: IngestedSbom['sourceType'];
  format: IngestedSbom['format'];
  tool_name: string | null;
  document_name: string | null;
  component_count: number;
  affected_count: number;
  kev_count: number;
  worst_severity: Severity;
  ingested_at: string;
}

interface CveRow {
  cve_id: string;
  aliases_json: string;
  title: string;
  description: string;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  cisa_kev: number;
  cisa_kev_date_added: string | null;
  cisa_kev_due_date: string | null;
  cisa_ransomware_use: string | null;
  vulncheck_kev: number;
  msrc_exploitability: string | null;
  msrc_severity: string | null;
  msrc_impact: string | null;
  msrc_kb_articles_json: string;
  msrc_fixed_builds_json: string;
  ssvc_decision: string | null;
  public_exploit_count: number;
  nuclei_template_count: number;
  nuclei_templates_json: string;
  cwes_json: string;
  consensus_status: CorrelatedCve['consensusStatus'];
  severity_disagreements_json: string;
  published_at: string | null;
  modified_at: string | null;
  cvenow_json: string | null;
  pwnwatch_json: string;
  sources_json: string;
}

interface AdvisoryRow {
  id: string;
  advisory_id: string;
  cve_id: string | null;
  aliases_json: string;
  source: PackageAdvisory['source'];
  ecosystem: string;
  package_name: string;
  canonical_name: string;
  title: string;
  severity: Severity;
  cvss_score: number | null;
  ranges_json: string;
  fixed_versions_json: string;
  malicious: number;
  published_at: string | null;
  url: string | null;
}

interface IncidentRow {
  id: string;
  source: LiveIncident['source'];
  slug: string;
  title: string;
  category: LiveIncident['category'];
  status: LiveIncident['status'];
  severity: Severity;
  patch_status: string | null;
  product: string | null;
  cve_ids_json: string;
  tags_json: string;
  stacks_json: string;
  affected_versions_json: string;
  fixed_versions_json: string;
  summary: string;
  url: string;
  started_at: string | null;
  updated_at: string;
  timeline_json: string | null;
  agent_brief: string | null;
}

interface BlastRadius {
  repositories: Array<{ id: string; fullName: string; platform: string; packageName: string; version: string; fixedVersions: string[] }>;
  assets: Array<{ id: string; name: string; exposure: string; platform: string; packageName: string; version: string }>;
}

const DEFAULT_POSTURE: RepositoryRecord['defenderPosture'] = {
  connectorConfigured: false,
  msdoEnabled: false,
  codeScanningAlerts: 0,
  secretScanningAlerts: 0,
  dependabotAlerts: 0,
  iacMisconfigurations: 0,
  sarifTools: [],
};

function mapRepoRow(row: RepoRow): RepositoryRecord {
  return {
    id: row.id,
    platform: row.platform,
    owner: row.owner,
    name: row.name,
    fullName: row.full_name,
    url: row.url,
    defaultBranch: row.default_branch,
    visibility: row.visibility,
    primaryLanguage: row.primary_language,
    stars: row.stars,
    defenderPosture: safeJsonParse(row.defender_posture_json, { ...DEFAULT_POSTURE, sarifTools: [] }),
    riskScore: row.risk_score,
    worstSeverity: row.worst_severity,
    cheapestAttackPath: row.cheapest_attack_path,
    latestSbomId: row.latest_sbom_id,
    componentCount: row.component_count,
    affectedComponentCount: row.affected_component_count,
    kevCount: row.kev_count,
    lastScannedAt: row.last_scanned_at,
    syntheticDemo: row.synthetic_demo === 1,
  };
}

function mapAssetRow(row: AssetRow): RuntimeAsset {
  return {
    id: row.id,
    source: row.source,
    name: row.name,
    platform: row.platform,
    osVersion: row.os_version,
    exposure: row.exposure,
    criticality: row.criticality,
    linkedRepoId: row.linked_repo_id,
    imageDigest: row.image_digest,
    riskScore: row.risk_score,
    worstSeverity: row.worst_severity,
    kevCount: row.kev_count,
    componentCount: row.component_count,
    affectedComponentCount: row.affected_component_count,
    lastSeenAt: row.last_seen_at,
    syntheticDemo: row.synthetic_demo === 1,
  };
}

function mapSbomRow(row: SbomRow): IngestedSbom {
  return {
    id: row.id,
    repoId: row.repo_id,
    assetId: row.asset_id,
    sourceType: row.source_type,
    format: row.format,
    toolName: row.tool_name,
    documentName: row.document_name,
    componentCount: row.component_count,
    affectedCount: row.affected_count,
    kevCount: row.kev_count,
    worstSeverity: row.worst_severity,
    ingestedAt: row.ingested_at,
  };
}

function mapCveRow(row: CveRow): CorrelatedCve {
  return {
    cveId: row.cve_id,
    aliases: safeJsonParse(row.aliases_json, []),
    title: row.title,
    description: row.description,
    severity: row.severity,
    cvssScore: row.cvss_score,
    cvssVector: row.cvss_vector,
    epssScore: row.epss_score,
    epssPercentile: row.epss_percentile,
    cisaKev: row.cisa_kev === 1,
    cisaKevDateAdded: row.cisa_kev_date_added,
    cisaKevDueDate: row.cisa_kev_due_date,
    cisaRansomwareUse: row.cisa_ransomware_use,
    vulncheckKev: row.vulncheck_kev === 1,
    msrcExploitability: row.msrc_exploitability,
    msrcSeverity: row.msrc_severity,
    msrcImpact: row.msrc_impact,
    msrcKbArticles: safeJsonParse(row.msrc_kb_articles_json, []),
    msrcFixedBuilds: safeJsonParse(row.msrc_fixed_builds_json, []),
    ssvcDecision: row.ssvc_decision,
    publicExploitCount: row.public_exploit_count,
    nucleiTemplateCount: row.nuclei_template_count,
    nucleiTemplates: safeJsonParse(row.nuclei_templates_json, []),
    cwes: safeJsonParse(row.cwes_json, []),
    consensusStatus: row.consensus_status,
    severityDisagreements: safeJsonParse(row.severity_disagreements_json, []),
    publishedAt: row.published_at,
    modifiedAt: row.modified_at,
    cveNow: safeJsonParse(row.cvenow_json, null),
    pwnWatchIncidents: safeJsonParse(row.pwnwatch_json, []),
    sources: safeJsonParse(row.sources_json, []),
  };
}

function mapAdvisoryRow(r: AdvisoryRow): PackageAdvisory {
  return {
    advisoryId: r.advisory_id,
    cveId: r.cve_id,
    aliases: safeJsonParse(r.aliases_json, []),
    source: r.source,
    ecosystem: r.ecosystem,
    packageName: r.package_name,
    canonicalName: r.canonical_name,
    title: r.title,
    severity: r.severity,
    cvssScore: r.cvss_score,
    ranges: safeJsonParse(r.ranges_json, []),
    fixedVersions: safeJsonParse(r.fixed_versions_json, []),
    malicious: r.malicious === 1,
    publishedAt: r.published_at,
    url: r.url,
  };
}

function mapIncidentRow(row: IncidentRow): LiveIncident {
  return {
    id: row.id,
    source: row.source,
    slug: row.slug,
    title: row.title,
    category: row.category,
    status: row.status,
    severity: row.severity,
    patchStatus: row.patch_status,
    product: row.product,
    cveIds: safeJsonParse(row.cve_ids_json, []),
    tags: safeJsonParse(row.tags_json, []),
    stacks: safeJsonParse(row.stacks_json, []),
    affectedVersions: safeJsonParse(row.affected_versions_json, []),
    fixedVersions: safeJsonParse(row.fixed_versions_json, []),
    summary: row.summary,
    url: row.url,
    startedAt: row.started_at,
    updatedAt: row.updated_at,
    timeline: safeJsonParse(row.timeline_json, undefined),
    agentBrief: row.agent_brief,
  };
}

export class IronbarkStore {
  readonly db: DatabaseSync;
  private txDepth = 0;
  private httpCacheWrites = 0;

  constructor(dbPath?: string) {
    this.db = openDatabase(dbPath);
    try {
      this.migrateEstate();
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  close(): void {
    this.db.close();
  }

  transaction<T>(fn: () => T, immediate = true): T {
    if (this.txDepth > 0) return fn();
    this.db.exec(immediate ? 'BEGIN IMMEDIATE' : 'BEGIN');
    this.txDepth += 1;
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    } finally {
      this.txDepth -= 1;
    }
  }

  isEmpty(): boolean {
    const row = this.db
      .prepare('SELECT (SELECT COUNT(*) FROM repositories) + (SELECT COUNT(*) FROM cves) AS c')
      .get() as { c: number } | undefined;
    return (row?.c ?? 0) === 0;
  }

  private migrateEstate(): void {
    if (this.db.prepare('PRAGMA user_version').get()?.user_version !== 0) return;
    this.transaction(() => {
      if (this.db.prepare('PRAGMA user_version').get()?.user_version !== 0) return;
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS search_documents (
          id INTEGER PRIMARY KEY, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL,
          title TEXT NOT NULL, subtitle TEXT NOT NULL, tokens TEXT NOT NULL,
          UNIQUE(entity_type, entity_id)
        );
        INSERT OR REPLACE INTO search_documents
          SELECT rowid, entity_type, entity_id, title, subtitle, tokens FROM search_index ORDER BY rowid;
        DELETE FROM search_index;
        INSERT INTO search_index(rowid, entity_type, entity_id, title, subtitle, tokens)
          SELECT id, entity_type, entity_id, title, subtitle, tokens FROM search_documents;
        CREATE TRIGGER IF NOT EXISTS search_doc_insert AFTER INSERT ON search_documents BEGIN
          INSERT INTO search_index(rowid, entity_type, entity_id, title, subtitle, tokens)
            VALUES(new.id, new.entity_type, new.entity_id, new.title, new.subtitle, new.tokens);
        END;
        CREATE TRIGGER IF NOT EXISTS search_doc_update AFTER UPDATE ON search_documents BEGIN
          UPDATE search_index SET title=new.title, subtitle=new.subtitle, tokens=new.tokens WHERE rowid=old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS search_doc_delete AFTER DELETE ON search_documents BEGIN
          DELETE FROM search_index WHERE rowid = old.id;
        END;
        CREATE TABLE IF NOT EXISTS advisory_rechecks (
          ecosystem TEXT NOT NULL, canonical_name TEXT NOT NULL, package_name TEXT NOT NULL, version TEXT NOT NULL,
          PRIMARY KEY(ecosystem, canonical_name, version)
        );
        INSERT OR IGNORE INTO advisory_rechecks
          SELECT ecosystem, canonical_name, package_name, substr(json_extract(ranges_json, '$[0]'), 3)
          FROM package_advisories WHERE source IN ('osv', 'cvenow', 'securitycontext')
          AND json_array_length(ranges_json) = 1 AND json_extract(ranges_json, '$[0]') LIKE '= %';
        UPDATE package_advisories SET id = json_array(upper(advisory_id), ecosystem, canonical_name, source,
          CASE WHEN json_array_length(ranges_json) = 1 AND json_extract(ranges_json, '$[0]') LIKE '= %'
          THEN json_extract(ranges_json, '$[0]') ELSE '' END);
        UPDATE package_advisories SET source='legacy-cache', id='legacy:' || id
          WHERE source IN ('osv', 'cvenow', 'securitycontext') AND json_array_length(ranges_json) = 1
          AND json_extract(ranges_json, '$[0]') LIKE '= %';
        UPDATE repositories SET latest_sbom_id = (
          SELECT id FROM sboms WHERE repo_id = repositories.id AND asset_id IS NULL
          ORDER BY ingested_at DESC, rowid DESC LIMIT 1
        ) WHERE latest_sbom_id IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM sboms WHERE id = repositories.latest_sbom_id AND repo_id = repositories.id AND asset_id IS NULL
        );
      `);
      for (const id of this.ownerIds('repositories')) this.refreshOwnerRisk('repositories', id);
      this.db.exec('PRAGMA user_version = 1');
    });
  }

  *ownerIds(table: 'repositories' | 'runtime_assets'): Generator<string> {
    let after = '';
    const stmt = this.db.prepare(`SELECT id FROM ${table} WHERE id > ? ORDER BY id LIMIT 256`);
    for (;;) {
      const page = stmt.all(after);
      if (page.length === 0) return;
      for (const row of page) {
        after = String(row.id);
        yield after;
      }
    }
  }

  refreshActiveOwner(table: 'repositories' | 'runtime_assets', id: string): void {
    this.transaction(() => {
      const hasInventory =
        table === 'repositories' ? this.getRepository(id)?.latestSbomId : this.listSboms({ assetId: id, limit: 1 }).length;
      if (hasInventory) this.refreshOwnerRisk(table, id);
    });
  }

  private refreshOwnerRisk(table: 'repositories' | 'runtime_assets', id: string): void {
    if (table === 'repositories') {
      const repo = this.getRepository(id);
      if (!repo) return;
      const sbom = repo.latestSbomId ? this.getSbom(repo.latestSbomId) : null;
      const items = sbom ? evaluateCachedStack(this, this.getSbomComponents(sbom.id)).items : [];
      const updated = applyRiskToRepository(repo, items, this.hasInternetFacingAsset(id));
      this.upsertRepository({ ...updated, lastScannedAt: sbom?.ingestedAt ?? repo.lastScannedAt });
    } else {
      const asset = this.getRuntimeAsset(id);
      if (!asset) return;
      const sbom = this.listSboms({ assetId: id, limit: 1 })[0];
      const items = sbom ? evaluateCachedStack(this, this.getSbomComponents(sbom.id)).items : [];
      this.upsertRuntimeAsset(applyRiskToAsset(asset, items));
    }
  }

  hasInternetFacingAsset(repoId: string): boolean {
    return Boolean(
      this.db.prepare("SELECT 1 FROM runtime_assets WHERE linked_repo_id = ? AND exposure = 'internet-facing' LIMIT 1").get(repoId),
    );
  }

  private indexSearch(entityType: string, entityId: string, title: string, subtitle: string, tokens: string): void {
    this.db
      .prepare(
        `INSERT INTO search_documents(entity_type, entity_id, title, subtitle, tokens) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(entity_type, entity_id) DO UPDATE SET title=excluded.title, subtitle=excluded.subtitle, tokens=excluded.tokens`,
      )
      .run(entityType, entityId, title, subtitle, tokens);
  }

  search(query: string, opts?: { entityType?: string; limit?: number }): Array<{
    entityType: string;
    entityId: string;
    title: string;
    subtitle: string;
  }> {
    const fts = sanitizeFtsQuery(query);
    if (!fts) return [];
    const limit = clampLimit(opts?.limit, 25, 100);
    const { where, params } = buildWhere([
      [true, 'search_index MATCH ?', fts],
      [opts?.entityType, 'entity_type = ?', opts?.entityType ?? ''],
    ]);
    const rows = this.db
      .prepare(`SELECT entity_type, entity_id, title, subtitle FROM search_index ${where} ORDER BY rank LIMIT ?`)
      .all(...params, limit) as Array<{ entity_type: string; entity_id: string; title: string; subtitle: string }>;
    return rows.map((r) => ({
      entityType: r.entity_type,
      entityId: r.entity_id,
      title: r.title,
      subtitle: r.subtitle,
    }));
  }

  upsertRepository(repo: RepositoryRecord): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO repositories (
          id, platform, owner, name, full_name, url, default_branch, visibility, primary_language,
          stars, defender_posture_json, risk_score, worst_severity, cheapest_attack_path,
          latest_sbom_id, component_count, affected_component_count, kev_count, last_scanned_at, synthetic_demo
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        repo.id,
        repo.platform,
        repo.owner,
        repo.name,
        repo.fullName,
        repo.url,
        repo.defaultBranch,
        repo.visibility,
        repo.primaryLanguage,
        repo.stars,
        JSON.stringify(repo.defenderPosture),
        repo.riskScore,
        repo.worstSeverity,
        repo.cheapestAttackPath,
        repo.latestSbomId,
        repo.componentCount,
        repo.affectedComponentCount,
        repo.kevCount,
        repo.lastScannedAt,
        repo.syntheticDemo ? 1 : 0,
      );

    this.indexSearch(
      'repository',
      repo.id,
      repo.fullName,
      `${repo.platform} · ${repo.primaryLanguage ?? 'Unknown'} · risk ${repo.riskScore}`,
      `${repo.id} ${repo.platform} ${repo.owner} ${repo.name} ${repo.fullName} ${repo.primaryLanguage ?? ''} ${repo.cheapestAttackPath ?? ''}`,
    );
  }

  getRepository(id: string): RepositoryRecord | null {
    const row = this.db.prepare('SELECT * FROM repositories WHERE id = ?').get(id) as RepoRow | undefined;
    return row ? mapRepoRow(row) : null;
  }

  getRepositoryByParts(platform: string, owner: string, name: string): RepositoryRecord | null {
    const row = this.db
      .prepare('SELECT * FROM repositories WHERE lower(platform) = lower(?) AND lower(owner) = lower(?) AND lower(name) = lower(?)')
      .get(platform, owner, name) as RepoRow | undefined;
    return row ? mapRepoRow(row) : null;
  }

  listRepositories(opts?: { platform?: string; severity?: string; q?: string; limit?: number }): RepositoryRecord[] {
    const { where, params } = buildWhere([
      [opts?.platform, 'platform = ?', opts?.platform ?? ''],
      [opts?.severity, 'worst_severity = ?', opts?.severity ?? ''],
      [opts?.q, '(full_name LIKE ? OR cheapest_attack_path LIKE ?)', `%${opts?.q ?? ''}%`, `%${opts?.q ?? ''}%`],
    ]);
    const limit = clampLimit(opts?.limit, 100, 200);
    const rows = this.db
      .prepare(`SELECT * FROM repositories ${where} ORDER BY risk_score DESC, kev_count DESC, full_name ASC LIMIT ?`)
      .all(...params, limit) as unknown as RepoRow[];
    return rows.map(mapRepoRow);
  }

  deleteRepository(id: string): boolean {
    return this.transaction(() => {
      this.db.prepare('DELETE FROM sboms WHERE repo_id = ? AND asset_id IS NULL').run(id);
      this.db.prepare('UPDATE runtime_assets SET linked_repo_id = NULL WHERE linked_repo_id = ?').run(id);
      const res = this.db.prepare('DELETE FROM repositories WHERE id = ?').run(id);
      this.db.prepare('DELETE FROM search_documents WHERE entity_type = ? AND entity_id = ?').run('repository', id);
      return Number(res.changes ?? 0) > 0;
    }, false);
  }

  upsertRuntimeAsset(asset: RuntimeAsset): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO runtime_assets (
          id, source, name, platform, os_version, exposure, criticality, linked_repo_id,
          image_digest, risk_score, worst_severity, kev_count, component_count, affected_component_count,
          last_seen_at, synthetic_demo
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        asset.id,
        asset.source,
        asset.name,
        asset.platform,
        asset.osVersion,
        asset.exposure,
        asset.criticality,
        asset.linkedRepoId,
        asset.imageDigest,
        asset.riskScore,
        asset.worstSeverity,
        asset.kevCount,
        asset.componentCount,
        asset.affectedComponentCount,
        asset.lastSeenAt,
        asset.syntheticDemo ? 1 : 0,
      );

    this.indexSearch(
      'asset',
      asset.id,
      asset.name,
      `${asset.source} · ${asset.platform} · ${asset.exposure}`,
      `${asset.id} ${asset.name} ${asset.platform} ${asset.osVersion ?? ''} ${asset.exposure} ${asset.linkedRepoId ?? ''}`,
    );
  }

  getRuntimeAsset(id: string): RuntimeAsset | null {
    const row = this.db.prepare('SELECT * FROM runtime_assets WHERE id = ?').get(id) as AssetRow | undefined;
    return row ? mapAssetRow(row) : null;
  }

  listRuntimeAssets(opts?: { source?: string; exposure?: string; linkedRepoId?: string; limit?: number }): RuntimeAsset[] {
    const { where, params } = buildWhere([
      [opts?.source, 'source = ?', opts?.source ?? ''],
      [opts?.exposure, 'exposure = ?', opts?.exposure ?? ''],
      [opts?.linkedRepoId, 'linked_repo_id = ?', opts?.linkedRepoId ?? ''],
    ]);
    const limit = clampLimit(opts?.limit, 100, 200);
    const rows = this.db
      .prepare(`SELECT * FROM runtime_assets ${where} ORDER BY risk_score DESC, name ASC LIMIT ?`)
      .all(...params, limit) as unknown as AssetRow[];
    return rows.map(mapAssetRow);
  }

  insertSbom(
    sbom: IngestedSbom,
    components: NormalizedComponent[],
    owner?: { repository?: RepositoryRecord | null; asset?: RuntimeAsset },
  ): void {
    this.transaction(() => {
      this.db
        .prepare(
          `INSERT INTO sboms (
            id, repo_id, asset_id, source_type, format, tool_name, document_name,
            component_count, affected_count, kev_count, worst_severity, ingested_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            repo_id = excluded.repo_id, asset_id = excluded.asset_id, source_type = excluded.source_type,
            format = excluded.format, tool_name = excluded.tool_name, document_name = excluded.document_name,
            component_count = excluded.component_count, affected_count = excluded.affected_count,
            kev_count = excluded.kev_count, worst_severity = excluded.worst_severity, ingested_at = excluded.ingested_at`,
        )
        .run(
          sbom.id,
          sbom.repoId,
          sbom.assetId,
          sbom.sourceType,
          sbom.format,
          sbom.toolName,
          sbom.documentName,
          sbom.componentCount,
          sbom.affectedCount,
          sbom.kevCount,
          sbom.worstSeverity,
          sbom.ingestedAt,
        );

      this.db.prepare('DELETE FROM sbom_components WHERE sbom_id = ?').run(sbom.id);
      this.db.prepare('DELETE FROM defender_findings WHERE sbom_id = ?').run(sbom.id);
      const insComp = this.db.prepare(
        `INSERT INTO sbom_components (
          sbom_id, repo_id, asset_id, purl, cpe, ecosystem, name, canonical_name, version, scope, relationship, license
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const insFinding = this.db.prepare('INSERT OR REPLACE INTO defender_findings VALUES (?, ?, ?, ?)');
      const insSearch = this.db.prepare(
        `INSERT INTO search_documents(entity_type, entity_id, title, subtitle, tokens) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(entity_type, entity_id) DO UPDATE SET title=excluded.title, subtitle=excluded.subtitle, tokens=excluded.tokens`,
      );
      const indexedPkgs = new Set<string>();
      for (const c of components) {
        insComp.run(
          sbom.id,
          sbom.repoId,
          sbom.assetId,
          c.purl,
          c.cpe ?? null,
          c.ecosystem,
          c.name,
          c.canonicalName,
          c.version,
          c.scope,
          c.relationship,
          c.license ?? null,
        );
        for (const observed of c.defenderFindings ?? []) {
          insFinding.run(sbom.id, c.purl, observed.cveId.toUpperCase(), observed.severity);
        }
        const pkgKey = `${c.ecosystem}/${c.canonicalName}`;
        if (!indexedPkgs.has(pkgKey) && indexedPkgs.size < 2000) {
          indexedPkgs.add(pkgKey);
          insSearch.run(
            'package',
            pkgKey,
            `${c.ecosystem}/${c.name}`,
            `Package in estate · ${c.version}`,
            `${c.purl} ${c.ecosystem} ${c.name} ${c.canonicalName} ${c.version}`,
          );
        }
      }
      if (owner?.repository) this.upsertRepository(owner.repository);
      if (owner?.asset) this.upsertRuntimeAsset(owner.asset);
    }, false);
  }

  getSbom(id: string): IngestedSbom | null {
    const row = this.db.prepare('SELECT * FROM sboms WHERE id = ?').get(id) as SbomRow | undefined;
    return row ? mapSbomRow(row) : null;
  }

  listSboms(opts?: { repoId?: string; assetId?: string; limit?: number }): IngestedSbom[] {
    const { where, params } = buildWhere([
      [opts?.repoId, 'repo_id = ?', opts?.repoId ?? ''],
      [opts?.assetId, 'asset_id = ?', opts?.assetId ?? ''],
    ]);
    const limit = clampLimit(opts?.limit, 50, 200);
    const rows = this.db
      .prepare(`SELECT * FROM sboms ${where} ORDER BY ingested_at DESC, rowid DESC LIMIT ?`)
      .all(...params, limit) as unknown as SbomRow[];
    return rows.map(mapSbomRow);
  }

  getSbomComponents(sbomId: string): NormalizedComponent[] {
    const findings = new Map<string, NonNullable<NormalizedComponent['defenderFindings']>>();
    for (const row of this.db.prepare('SELECT purl, cve_id, severity FROM defender_findings WHERE sbom_id=?').all(sbomId)) {
      const key = String(row.purl);
      const list = findings.get(key) ?? [];
      list.push({ cveId: String(row.cve_id), severity: row.severity as Severity });
      findings.set(key, list);
    }
    const rows = this.db
      .prepare('SELECT purl, cpe, ecosystem, name, canonical_name, version, scope, relationship, license FROM sbom_components WHERE sbom_id = ?')
      .all(sbomId) as Array<{
      purl: string;
      cpe: string | null;
      ecosystem: string;
      name: string;
      canonical_name: string;
      version: string;
      scope: NormalizedComponent['scope'];
      relationship: NormalizedComponent['relationship'];
      license: string | null;
    }>;
    return rows.map((r) => ({
      purl: r.purl,
      defenderFindings: findings.get(r.purl),
      cpe: r.cpe ?? undefined,
      ecosystem: r.ecosystem,
      name: r.name,
      canonicalName: r.canonical_name,
      version: r.version,
      scope: r.scope,
      relationship: r.relationship,
      license: r.license ?? undefined,
    }));
  }

  deleteSbom(id: string): boolean {
    return this.transaction(() => {
      const existing = this.getSbom(id);
      const res = this.db.prepare('DELETE FROM sboms WHERE id = ?').run(id);
      if (existing?.assetId) this.refreshOwnerRisk('runtime_assets', existing.assetId);
      if (existing?.repoId && !existing.assetId) {
        const updated = this.db
          .prepare(
            `UPDATE repositories SET latest_sbom_id = (
               SELECT id FROM sboms WHERE repo_id = ? AND asset_id IS NULL ORDER BY ingested_at DESC, rowid DESC LIMIT 1
             ) WHERE id = ? AND latest_sbom_id = ?`,
          )
          .run(existing.repoId, existing.repoId, id);
        if (updated.changes) this.refreshOwnerRisk('repositories', existing.repoId);
      }
      return Number(res.changes ?? 0) > 0;
    });
  }

  upsertCve(cve: CorrelatedCve): void {
    const id = cve.cveId.toUpperCase();
    this.db
      .prepare(
        `INSERT OR REPLACE INTO cves (
          cve_id, aliases_json, title, description, severity, cvss_score, cvss_vector,
          epss_score, epss_percentile, cisa_kev, cisa_kev_date_added, cisa_kev_due_date,
          cisa_ransomware_use, vulncheck_kev, msrc_exploitability, msrc_severity, msrc_impact,
          msrc_kb_articles_json, msrc_fixed_builds_json, ssvc_decision, public_exploit_count,
          nuclei_template_count, nuclei_templates_json, cwes_json, consensus_status,
          severity_disagreements_json, published_at, modified_at, cvenow_json, pwnwatch_json,
          sources_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        JSON.stringify(cve.aliases),
        cve.title,
        cve.description,
        cve.severity,
        cve.cvssScore,
        cve.cvssVector,
        cve.epssScore,
        cve.epssPercentile,
        cve.cisaKev ? 1 : 0,
        cve.cisaKevDateAdded,
        cve.cisaKevDueDate,
        cve.cisaRansomwareUse,
        cve.vulncheckKev ? 1 : 0,
        cve.msrcExploitability,
        cve.msrcSeverity,
        cve.msrcImpact,
        JSON.stringify(cve.msrcKbArticles),
        JSON.stringify(cve.msrcFixedBuilds),
        cve.ssvcDecision,
        cve.publicExploitCount,
        cve.nucleiTemplateCount,
        JSON.stringify(cve.nucleiTemplates),
        JSON.stringify(cve.cwes),
        cve.consensusStatus,
        JSON.stringify(cve.severityDisagreements),
        cve.publishedAt,
        cve.modifiedAt,
        cve.cveNow ? JSON.stringify(cve.cveNow) : null,
        JSON.stringify(cve.pwnWatchIncidents),
        JSON.stringify(cve.sources),
        new Date().toISOString(),
      );

    this.indexSearch(
      'cve',
      id,
      id,
      `${cve.severity.toUpperCase()} · ${cve.title}`,
      `${cve.cveId} ${cve.aliases.join(' ')} ${cve.title} ${cve.msrcKbArticles.join(' ')} ${cve.cwes.join(' ')} ${cve.pwnWatchIncidents.map((p) => p.slug).join(' ')}`,
    );
  }

  cachedCoverage(purl: string): { checked: DatabaseId[]; observedAt: string } | null {
    const row = this.db.prepare('SELECT checked_json, observed_at FROM scan_coverage WHERE purl=?').get(purl);
    return row ? { checked: safeJsonParse<DatabaseId[]>(String(row.checked_json), []), observedAt: String(row.observed_at) } : null;
  }

  saveCoverage(checked: Map<string, DatabaseId[]>, observedAt: string): void {
    this.transaction(() => {
      const insert = this.db.prepare(
        `INSERT INTO scan_coverage VALUES (?, ?, ?)
         ON CONFLICT(purl) DO UPDATE SET checked_json=excluded.checked_json, observed_at=excluded.observed_at`,
      );
      for (const [purl, sources] of checked) insert.run(purl, JSON.stringify(sources), observedAt);
    });
  }

  cacheKevMembers(ids: string[]): void {
    const sorted = [...ids].sort();
    const digest = createHash('sha256').update(JSON.stringify(sorted)).digest('hex');
    if (this.db.prepare('SELECT 1 FROM kev_catalog_state WHERE digest=?').get(digest)) return;
    this.transaction(() => {
      this.db.exec('DELETE FROM kev_members');
      const insert = this.db.prepare('INSERT INTO kev_members VALUES (?)');
      for (const id of sorted) insert.run(id);
      this.db.prepare('INSERT OR REPLACE INTO kev_catalog_state VALUES (1, ?)').run(digest);
    });
  }

  hasKevCatalog(): boolean {
    return Boolean(this.db.prepare('SELECT 1 FROM kev_catalog_state').get());
  }

  hasKevMember(id: string): boolean {
    return Boolean(this.db.prepare('SELECT 1 FROM kev_members WHERE cve_id = ?').get(id.toUpperCase()));
  }

  getCveById(id: string): CorrelatedCve | null {
    const row = this.db.prepare('SELECT * FROM cves WHERE cve_id = ?').get(id.toUpperCase()) as CveRow | undefined;
    return row ? mapCveRow(row) : null;
  }

  getCve(id: string): CorrelatedCve | null {
    const norm = id.trim().toUpperCase();
    const direct = this.getCveById(norm);
    if (direct) return direct;
    const rows = this.db
      .prepare('SELECT * FROM cves WHERE upper(aliases_json) LIKE ? LIMIT 5')
      .all(`%${norm}%`) as unknown as CveRow[];
    for (const r of rows) {
      const mapped = mapCveRow(r);
      if (mapped.aliases.some((a) => a.toUpperCase() === norm)) return mapped;
    }
    return null;
  }

  listCveIds(): string[] {
    return (this.db.prepare('SELECT cve_id FROM cves').all() as Array<{ cve_id: string }>).map((r) => r.cve_id);
  }

  listCves(opts?: {
    severity?: string;
    kevOnly?: boolean;
    msrcOnly?: boolean;
    pwnWatchOnly?: boolean;
    cveNowCriticalOnly?: boolean;
    consensus?: string;
    q?: string;
    limit?: number;
  }): CorrelatedCve[] {
    const { where, params } = buildWhere([
      [opts?.severity, 'severity = ?', opts?.severity ?? ''],
      [opts?.kevOnly, 'cisa_kev = 1'],
      [opts?.msrcOnly, 'msrc_severity IS NOT NULL'],
      [opts?.pwnWatchOnly, "pwnwatch_json != '[]'"],
      [opts?.cveNowCriticalOnly, 'cvenow_json LIKE \'%"criticalValue":true%\''],
      [opts?.consensus, 'consensus_status = ?', opts?.consensus ?? ''],
      [opts?.q, '(cve_id LIKE ? OR title LIKE ? OR description LIKE ?)', `%${opts?.q ?? ''}%`, `%${opts?.q ?? ''}%`, `%${opts?.q ?? ''}%`],
    ]);
    const limit = clampLimit(opts?.limit, 100, 250);
    const rows = this.db
      .prepare(
        `SELECT * FROM cves ${where}
         ORDER BY cisa_kev DESC,
           CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
           COALESCE(cvss_score, 0) DESC,
           COALESCE(epss_score, 0) DESC
         LIMIT ?`,
      )
      .all(...params, limit) as unknown as CveRow[];
    return rows.map(mapCveRow);
  }

  upsertPackageAdvisory(adv: PackageAdvisory): void {
    const eco = normalizeEcosystem(adv.ecosystem);
    const canon = canonicalizePackageName(eco, adv.canonicalName || adv.packageName);
    const observation = adv.ranges.length === 1 && adv.ranges[0]?.startsWith('= ') ? adv.ranges[0] : '';
    const id = JSON.stringify([adv.advisoryId.toUpperCase(), eco, canon, adv.source, observation]);
    this.db
      .prepare(
        `INSERT INTO package_advisories (
          id, advisory_id, cve_id, aliases_json, source, ecosystem, package_name,
          canonical_name, title, severity, cvss_score, ranges_json, fixed_versions_json,
          malicious, published_at, url
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          cve_id = COALESCE(excluded.cve_id, package_advisories.cve_id),
          aliases_json = excluded.aliases_json,
          title = excluded.title,
          severity = excluded.severity,
          cvss_score = COALESCE(excluded.cvss_score, package_advisories.cvss_score),
          ranges_json = excluded.ranges_json,
          fixed_versions_json = excluded.fixed_versions_json,
          malicious = MAX(package_advisories.malicious, excluded.malicious),
          published_at = COALESCE(excluded.published_at, package_advisories.published_at),
          url = COALESCE(excluded.url, package_advisories.url)`,
      )
      .run(
        id,
        adv.advisoryId,
        adv.cveId ? adv.cveId.toUpperCase() : null,
        JSON.stringify(adv.aliases),
        adv.source,
        eco,
        adv.packageName,
        canon,
        adv.title,
        adv.severity,
        adv.cvssScore,
        JSON.stringify(adv.ranges),
        JSON.stringify(adv.fixedVersions),
        adv.malicious ? 1 : 0,
        adv.publishedAt,
        adv.url,
      );
  }

  pendingAdvisoryVersions(ecosystem: string, canonicalName: string): string[] {
    return this.db
      .prepare('SELECT version FROM advisory_rechecks WHERE ecosystem=? AND canonical_name=?')
      .all(ecosystem, canonicalName)
      .map((row) => String(row.version));
  }

  finishAdvisoryRecheck(comp: NormalizedComponent): void {
    this.transaction(() => {
      this.db
        .prepare(
          `DELETE FROM package_advisories WHERE source='legacy-cache' AND ecosystem=?
           AND canonical_name=? AND json_extract(ranges_json, '$[0]')=?`,
        )
        .run(comp.ecosystem, comp.canonicalName, `= ${comp.version}`);
      this.db
        .prepare('DELETE FROM advisory_rechecks WHERE ecosystem=? AND canonical_name=? AND version=?')
        .run(comp.ecosystem, comp.canonicalName, comp.version);
    });
  }

  findAdvisoriesForPackage(ecosystem: string, name: string): PackageAdvisory[] {
    const eco = normalizeEcosystem(ecosystem);
    const canon = canonicalizePackageName(eco, name);
    const rows = this.db
      .prepare('SELECT * FROM package_advisories WHERE ecosystem = ? AND (canonical_name = ? OR lower(package_name) = lower(?))')
      .all(eco, canon, name) as unknown as AdvisoryRow[];
    return rows.map(mapAdvisoryRow);
  }

  private findMatchingAdvisoriesByCve(cveId: string): PackageAdvisory[] {
    const up = cveId.trim().toUpperCase();
    const rows = this.db
      .prepare('SELECT * FROM package_advisories WHERE cve_id = ? OR upper(advisory_id) = ? OR upper(aliases_json) LIKE ?')
      .all(up, up, `%${up}%`) as unknown as AdvisoryRow[];
    return rows.map(mapAdvisoryRow);
  }

  upsertIncident(inc: LiveIncident): void {
    this.db
      .prepare(
        `INSERT INTO incidents (
          id, source, slug, title, category, status, severity, patch_status, product,
          cve_ids_json, tags_json, stacks_json, affected_versions_json, fixed_versions_json,
          summary, url, started_at, updated_at, timeline_json, agent_brief
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          title = excluded.title, category = excluded.category, status = excluded.status,
          severity = excluded.severity, patch_status = excluded.patch_status, product = excluded.product,
          cve_ids_json = excluded.cve_ids_json, tags_json = excluded.tags_json, stacks_json = excluded.stacks_json,
          affected_versions_json = excluded.affected_versions_json, fixed_versions_json = excluded.fixed_versions_json,
          summary = excluded.summary, url = excluded.url,
          started_at = COALESCE(excluded.started_at, incidents.started_at),
          updated_at = excluded.updated_at,
          timeline_json = COALESCE(excluded.timeline_json, incidents.timeline_json),
          agent_brief = COALESCE(excluded.agent_brief, incidents.agent_brief)`,
      )
      .run(
        inc.id,
        inc.source,
        inc.slug,
        inc.title,
        inc.category,
        inc.status,
        inc.severity,
        inc.patchStatus,
        inc.product,
        JSON.stringify(inc.cveIds),
        JSON.stringify(inc.tags),
        JSON.stringify(inc.stacks),
        JSON.stringify(inc.affectedVersions),
        JSON.stringify(inc.fixedVersions),
        inc.summary,
        inc.url,
        inc.startedAt,
        inc.updatedAt,
        inc.timeline ? JSON.stringify(inc.timeline) : null,
        inc.agentBrief ?? null,
      );

    this.indexSearch(
      'incident',
      inc.id,
      inc.title,
      `${inc.source} · ${inc.category} · ${inc.status} · ${inc.product ?? ''}`,
      `${inc.slug} ${inc.title} ${inc.product ?? ''} ${inc.cveIds.join(' ')} ${inc.tags.join(' ')} ${inc.stacks.join(' ')}`,
    );
  }

  getIncident(idOrSlug: string): LiveIncident | null {
    const row = this.db.prepare('SELECT * FROM incidents WHERE id = ? OR slug = ?').get(idOrSlug, idOrSlug) as
      | IncidentRow
      | undefined;
    return row ? this.attachIncidentEstateMatch(mapIncidentRow(row)) : null;
  }

  listIncidents(opts?: {
    source?: string;
    category?: string;
    status?: string;
    tag?: string;
    inEstate?: boolean;
    limit?: number;
  }): LiveIncident[] {
    const tagLower = opts?.tag?.toLowerCase() ?? '';
    const { where, params } = buildWhere([
      [opts?.source, 'source = ?', opts?.source ?? ''],
      [opts?.category, 'category = ?', opts?.category ?? ''],
      [opts?.status, 'status = ?', opts?.status ?? ''],
      [opts?.tag, '(lower(tags_json) LIKE ? OR lower(stacks_json) LIKE ?)', `%${tagLower}%`, `%${tagLower}%`],
    ]);
    const limit = clampLimit(opts?.limit, 100, 300);
    const blastCache = new Map<string, BlastRadius>();

    if (opts?.inEstate) {
      const out: LiveIncident[] = [];
      const stmt = this.db.prepare(`SELECT * FROM incidents ${where} ORDER BY updated_at DESC`);
      for (const raw of stmt.iterate(...params)) {
        const enriched = this.attachIncidentEstateMatch(mapIncidentRow(raw as unknown as IncidentRow), blastCache);
        if (enriched.inEstate) {
          out.push(enriched);
          if (out.length >= limit) break;
        }
      }
      return out;
    }

    const rows = this.db
      .prepare(`SELECT * FROM incidents ${where} ORDER BY updated_at DESC LIMIT ?`)
      .all(...params, limit) as unknown as IncidentRow[];
    return rows.map((r) => this.attachIncidentEstateMatch(mapIncidentRow(r), blastCache));
  }

  findIncidentsForCve(cveId: string): LiveIncident[] {
    const up = cveId.trim().toUpperCase();
    const rows = this.db
      .prepare('SELECT * FROM incidents WHERE upper(cve_ids_json) LIKE ? ORDER BY updated_at DESC')
      .all(`%${up}%`) as unknown as IncidentRow[];
    return rows.map(mapIncidentRow).filter((inc) => inc.cveIds.some((id) => id.toUpperCase() === up));
  }

  private getCachedBlastRadius(cveId: string, cache?: Map<string, BlastRadius>): BlastRadius {
    if (!cache) return this.getEstateBlastRadius(cveId);
    const key = cveId.trim().toUpperCase();
    let hit = cache.get(key);
    if (!hit) {
      hit = this.getEstateBlastRadius(key);
      cache.set(key, hit);
    }
    return hit;
  }

  private attachIncidentEstateMatch(inc: LiveIncident, blastCache?: Map<string, BlastRadius>): LiveIncident {
    const repoIds = new Set<string>();
    const assetIds = new Set<string>();
    for (const cveId of inc.cveIds) {
      const blast = this.getCachedBlastRadius(cveId, blastCache);
      for (const r of blast.repositories) repoIds.add(r.id);
      for (const a of blast.assets) assetIds.add(a.id);
    }
    if (
      inc.cveIds.length === 0 &&
      repoIds.size === 0 &&
      assetIds.size === 0 &&
      inc.tags.some((t) => ['microsoft', 'windows', 'entra', 'dotnet'].includes(t.toLowerCase()))
    ) {
      const windowsOrDotnet = this.db
        .prepare(
          `SELECT DISTINCT repo_id, asset_id FROM sbom_components
           WHERE sbom_id IN ${ACTIVE_SBOMS_SUBQUERY} AND ecosystem IN ('windows', 'nuget')
           LIMIT 20`,
        )
        .all() as Array<{ repo_id: string | null; asset_id: string | null }>;
      for (const row of windowsOrDotnet) {
        if (row.repo_id && !row.asset_id) repoIds.add(row.repo_id);
        if (row.asset_id) assetIds.add(row.asset_id);
      }
    }
    return {
      ...inc,
      inEstate: repoIds.size > 0 || assetIds.size > 0,
      matchedRepoIds: Array.from(repoIds),
      matchedAssetIds: Array.from(assetIds),
    };
  }

  insertEscalation(esc: {
    id: string;
    cveId: string;
    kind: EscalationEvent['kind'];
    title: string;
    severity: Severity;
    source: DatabaseId;
    occurredAt: string;
    url: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO escalations (id, cve_id, kind, title, severity, source, occurred_at, url)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           title = excluded.title, severity = excluded.severity,
           occurred_at = excluded.occurred_at, url = excluded.url`,
      )
      .run(esc.id, esc.cveId, esc.kind, esc.title, esc.severity, esc.source, esc.occurredAt, esc.url);
  }

  listEscalations(opts?: { scope?: 'estate' | 'all'; severity?: string; kind?: string; limit?: number }): EscalationEvent[] {
    const { where, params } = buildWhere([
      [opts?.severity, 'severity = ?', opts?.severity ?? ''],
      [opts?.kind, 'kind = ?', opts?.kind ?? ''],
    ]);
    const limit = clampLimit(opts?.limit, 50, 200);
    const blastCache = new Map<string, BlastRadius>();
    const mapEsc = (r: {
      id: string;
      cve_id: string;
      kind: EscalationEvent['kind'];
      title: string;
      severity: Severity;
      source: DatabaseId;
      occurred_at: string;
      url: string | null;
    }): EscalationEvent => {
      const blast = this.getCachedBlastRadius(r.cve_id, blastCache);
      return {
        id: r.id,
        cveId: r.cve_id,
        kind: r.kind,
        title: r.title,
        severity: r.severity,
        source: r.source,
        occurredAt: r.occurred_at,
        inEstate: blast.repositories.length > 0 || blast.assets.length > 0,
        affectedRepos: blast.repositories.length,
        affectedAssets: blast.assets.length,
        url: r.url,
      };
    };

    if (opts?.scope === 'estate') {
      const out: EscalationEvent[] = [];
      const stmt = this.db.prepare(`SELECT * FROM escalations ${where} ORDER BY occurred_at DESC`);
      for (const raw of stmt.iterate(...params)) {
        const enriched = mapEsc(raw as Parameters<typeof mapEsc>[0]);
        if (enriched.inEstate) {
          out.push(enriched);
          if (out.length >= limit) break;
        }
      }
      return out;
    }

    const rows = this.db
      .prepare(`SELECT * FROM escalations ${where} ORDER BY occurred_at DESC LIMIT ?`)
      .all(...params, limit) as unknown as Array<Parameters<typeof mapEsc>[0]>;
    return rows.map(mapEsc);
  }

  recordConnectorRun(run: {
    connectorId: ConnectorStatus['id'];
    status: ConnectorStatus['lastStatus'];
    message: string;
    recordsSynced: number;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO connector_runs (connector_id, last_run_at, last_status, last_message, records_synced)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(run.connectorId, new Date().toISOString(), run.status, run.message, run.recordsSynced);
  }

  getConnectorRun(connectorId: string): {
    lastRunAt: string | null;
    lastStatus: ConnectorStatus['lastStatus'];
    lastMessage: string | null;
    recordsSynced: number;
  } | null {
    const row = this.db
      .prepare('SELECT last_run_at, last_status, last_message, records_synced FROM connector_runs WHERE connector_id = ?')
      .get(connectorId) as
      | { last_run_at: string | null; last_status: ConnectorStatus['lastStatus']; last_message: string | null; records_synced: number }
      | undefined;
    if (!row) return null;
    return {
      lastRunAt: row.last_run_at,
      lastStatus: row.last_status,
      lastMessage: row.last_message,
      recordsSynced: row.records_synced,
    };
  }

  getHttpCacheEntry(
    cacheKey: string,
    maxAgeMs: number,
  ): { body: string; statusCode: number; etag: string | null; expired: boolean } | null {
    const row = this.db
      .prepare('SELECT body, status_code, etag, fetched_at FROM http_cache WHERE cache_key = ?')
      .get(cacheKey) as { body: string; status_code: number; etag: string | null; fetched_at: number } | undefined;
    if (!row) return null;
    return {
      body: row.body,
      statusCode: row.status_code,
      etag: row.etag,
      expired: Date.now() - row.fetched_at > maxAgeMs,
    };
  }

  touchHttpCache(cacheKey: string, etag?: string | null): void {
    if (etag !== undefined) {
      this.db.prepare('UPDATE http_cache SET fetched_at = ?, etag = ? WHERE cache_key = ?').run(Date.now(), etag, cacheKey);
    } else {
      this.db.prepare('UPDATE http_cache SET fetched_at = ? WHERE cache_key = ?').run(Date.now(), cacheKey);
    }
  }

  setHttpCache(cacheKey: string, body: string, statusCode: number, etag?: string | null): void {
    this.db
      .prepare('INSERT OR REPLACE INTO http_cache (cache_key, body, status_code, etag, fetched_at) VALUES (?, ?, ?, ?, ?)')
      .run(cacheKey, body, statusCode, etag ?? null, Date.now());

    this.httpCacheWrites += 1;
    if (this.httpCacheWrites % 100 === 0) {
      this.pruneHttpCache(24 * 60 * 60 * 1000);
    }
  }

  pruneHttpCache(maxAgeMs = 24 * 60 * 60 * 1000, maxRows = 2000): number {
    const expiredRes = this.db.prepare('DELETE FROM http_cache WHERE fetched_at < ?').run(Date.now() - maxAgeMs);
    let removed = Number(expiredRes.changes ?? 0);
    const total = (this.db.prepare('SELECT COUNT(*) AS c FROM http_cache').get() as { c: number } | undefined)?.c ?? 0;
    if (total > maxRows) {
      const evictRes = this.db
        .prepare('DELETE FROM http_cache WHERE cache_key IN (SELECT cache_key FROM http_cache ORDER BY fetched_at ASC LIMIT ?)')
        .run(total - maxRows);
      removed += Number(evictRes.changes ?? 0);
    }
    return removed;
  }

  getEstateBlastRadius(cveId: string): BlastRadius {
    const advisories = this.findMatchingAdvisoriesByCve(cveId);
    const matchedRepos = new Map<string, BlastRadius['repositories'][number]>();
    const matchedAssets = new Map<string, BlastRadius['assets'][number]>();

    const observed = this.db
      .prepare(
        `SELECT DISTINCT a.id, a.name, a.exposure, a.platform, c.name AS packageName, c.version
         FROM defender_findings f
         JOIN sbom_components c ON c.sbom_id = f.sbom_id AND c.purl = f.purl
         JOIN runtime_assets a ON a.id = c.asset_id
         WHERE f.cve_id = ? AND f.sbom_id IN ${ACTIVE_SBOMS_SUBQUERY}`,
      )
      .all(cveId.toUpperCase()) as Array<{
      id: string;
      name: string;
      exposure: string;
      platform: string;
      packageName: string;
      version: string;
    }>;
    for (const row of observed) {
      matchedAssets.set(`${row.id}:${row.packageName}@${row.version}`, {
        id: row.id,
        name: row.name,
        exposure: row.exposure,
        platform: row.platform,
        packageName: row.packageName,
        version: row.version,
      });
    }

    if (advisories.length > 0) {
      const compStmt = this.db.prepare(
        `SELECT c.repo_id, c.asset_id, c.name, c.version,
                r.full_name AS repo_full_name, r.platform AS repo_platform,
                a.name AS asset_name, a.exposure AS asset_exposure, a.platform AS asset_platform
         FROM sbom_components c
         LEFT JOIN repositories r ON r.id = c.repo_id AND c.asset_id IS NULL
         LEFT JOIN runtime_assets a ON a.id = c.asset_id
         WHERE c.sbom_id IN ${ACTIVE_SBOMS_SUBQUERY} AND c.ecosystem = ? AND c.canonical_name = ?`,
      );
      for (const adv of advisories) {
        const comps = compStmt.all(adv.ecosystem, adv.canonicalName) as Array<{
          repo_id: string | null;
          asset_id: string | null;
          name: string;
          version: string;
          repo_full_name: string | null;
          repo_platform: string | null;
          asset_name: string | null;
          asset_exposure: string | null;
          asset_platform: string | null;
        }>;
        for (const comp of comps) {
          if (adv.ranges.length > 0 && !adv.ranges.some((r) => isVersionInRange(comp.version, r))) continue;
          if (comp.repo_id && !comp.asset_id && comp.repo_full_name) {
            const key = `${comp.repo_id}:${comp.name}@${comp.version}`;
            if (!matchedRepos.has(key)) {
              matchedRepos.set(key, {
                id: comp.repo_id,
                fullName: comp.repo_full_name,
                platform: comp.repo_platform ?? 'upload',
                packageName: comp.name,
                version: comp.version,
                fixedVersions: adv.fixedVersions,
              });
            }
          }
          if (comp.asset_id && comp.asset_name) {
            const key = `${comp.asset_id}:${comp.name}@${comp.version}`;
            if (!matchedAssets.has(key)) {
              matchedAssets.set(key, {
                id: comp.asset_id,
                name: comp.asset_name,
                exposure: comp.asset_exposure ?? 'unknown',
                platform: comp.asset_platform ?? '',
                packageName: comp.name,
                version: comp.version,
              });
            }
          }
        }
      }
    }

    return {
      repositories: Array.from(matchedRepos.values()),
      assets: Array.from(matchedAssets.values()),
    };
  }

  listPackages(opts?: { ecosystem?: string; status?: string; q?: string; limit?: number }): Array<{
    ecosystem: string;
    name: string;
    canonicalName: string;
    versions: string[];
    repositoryCount: number;
    assetCount: number;
    advisoryCount: number;
    worstSeverity: Severity;
  }> {
    const eco = opts?.ecosystem ? normalizeEcosystem(opts.ecosystem) : undefined;
    const { where, params } = buildWhere([
      [true, `c.sbom_id IN ${ACTIVE_SBOMS_SUBQUERY}`],
      [eco, 'c.ecosystem = ?', eco ?? ''],
      [opts?.q, '(c.name LIKE ? OR c.canonical_name LIKE ?)', `%${opts?.q ?? ''}%`, `%${opts?.q ?? ''}%`],
    ]);
    const rows = this.db
      .prepare(
        `SELECT coverage.checked_json AS checked, c.ecosystem, c.name, c.canonical_name, c.version, c.repo_id, c.asset_id, f.cve_id, f.severity
         FROM sbom_components c
         LEFT JOIN defender_findings f ON f.sbom_id=c.sbom_id AND f.purl=c.purl
         LEFT JOIN scan_coverage coverage ON coverage.purl=c.purl ${where}`,
      )
      .all(...params) as Array<{
      ecosystem: string;
      name: string;
      canonical_name: string;
      version: string;
      repo_id: string | null;
      asset_id: string | null;
      cve_id: string | null;
      checked: string | null;
      severity: Severity;
    }>;

    const groups = new Map<
      string,
      {
        ecosystem: string;
        name: string;
        canonicalName: string;
        observedCves: Set<string>;
        observedWorst: Severity;
        complete: boolean;
        versions: Set<string>;
        repos: Set<string>;
        assets: Set<string>;
      }
    >();

    const coverageMemo = new Map<string, boolean>();
    for (const r of rows) {
      const key = `${r.ecosystem}:${r.canonical_name}`;
      let g = groups.get(key);
      if (!g) {
        g = {
          ecosystem: r.ecosystem,
          name: r.name,
          canonicalName: r.canonical_name,
          observedCves: new Set(),
          observedWorst: 'none',
          complete: true,
          versions: new Set(),
          repos: new Set(),
          assets: new Set(),
        };
        groups.set(key, g);
      }
      const covKey = `${r.ecosystem}\0${r.version}\0${r.checked ?? ''}`;
      let cov = coverageMemo.get(covKey);
      if (cov === undefined) {
        cov = hasPackageCoverage(r.ecosystem, r.version, r.checked);
        coverageMemo.set(covKey, cov);
      }
      if (!cov) g.complete = false;
      if (r.cve_id) {
        g.observedCves.add(r.cve_id);
        g.observedWorst = maxSeverity(g.observedWorst, r.severity);
      }
      g.versions.add(r.version);
      if (r.repo_id && !r.asset_id) g.repos.add(r.repo_id);
      if (r.asset_id) g.assets.add(r.asset_id);
    }

    // Batch-load advisories once instead of N+1 queries per package
    const advByPkg = new Map<string, PackageAdvisory[]>();
    const advRows = (
      eco
        ? this.db.prepare('SELECT * FROM package_advisories WHERE ecosystem = ?').all(eco)
        : this.db.prepare('SELECT * FROM package_advisories').all()
    ) as unknown as AdvisoryRow[];
    for (const raw of advRows) {
      const adv = mapAdvisoryRow(raw);
      const keys = new Set([`${adv.ecosystem}:${adv.canonicalName}`, `${adv.ecosystem}:${adv.packageName.toLowerCase()}`]);
      for (const k of keys) {
        const list = advByPkg.get(k) ?? [];
        list.push(adv);
        advByPkg.set(k, list);
      }
    }

    const out = [];
    for (const g of groups.values()) {
      const advs = advByPkg.get(`${g.ecosystem}:${g.canonicalName}`) ?? advByPkg.get(`${g.ecosystem}:${g.name.toLowerCase()}`) ?? [];
      let worst = g.observedWorst;
      const matchingAdvs = g.observedCves;
      for (const ver of g.versions) {
        for (const adv of advs) {
          if (adv.ranges.length === 0 || adv.ranges.some((rng) => isVersionInRange(ver, rng))) {
            matchingAdvs.add(adv.advisoryId);
            worst = maxSeverity(worst, adv.severity);
          }
        }
      }
      if (opts?.status === 'affected' && matchingAdvs.size === 0) continue;
      if (opts?.status === 'clean' && (matchingAdvs.size > 0 || !g.complete)) continue;
      if (opts?.status === 'undetermined' && (matchingAdvs.size > 0 || g.complete)) continue;

      out.push({
        ecosystem: g.ecosystem,
        name: g.name,
        canonicalName: g.canonicalName,
        versions: Array.from(g.versions),
        repositoryCount: g.repos.size,
        assetCount: g.assets.size,
        advisoryCount: matchingAdvs.size,
        worstSeverity: worst,
      });
    }

    out.sort(
      (a, b) =>
        SEVERITY_RANK[b.worstSeverity] - SEVERITY_RANK[a.worstSeverity] ||
        b.repositoryCount + b.assetCount - (a.repositoryCount + a.assetCount),
    );
    return out.slice(0, clampLimit(opts?.limit, 150, 500));
  }

  getPackageDetail(ecosystem: string, name: string): {
    ecosystem: string;
    name: string;
    canonicalName: string;
    advisories: PackageAdvisory[];
    occurrences: Array<{
      version: string;
      scope: string;
      relationship: string;
      repoId: string | null;
      repoName: string | null;
      assetId: string | null;
      assetName: string | null;
      affected: boolean;
      status: VerdictStatus;
    }>;
  } {
    const eco = normalizeEcosystem(ecosystem);
    const canon = canonicalizePackageName(eco, name);
    const advisories = this.findAdvisoriesForPackage(eco, canon);
    const comps = this.db
      .prepare(
        `SELECT c.name, c.version, c.scope, c.relationship, c.repo_id, c.asset_id,
                r.full_name AS repo_name, a.name AS asset_name,
                coverage.checked_json AS checked,
                EXISTS(SELECT 1 FROM defender_findings f WHERE f.sbom_id=c.sbom_id AND f.purl=c.purl) AS observed
         FROM sbom_components c
         LEFT JOIN repositories r ON r.id = c.repo_id AND c.asset_id IS NULL
         LEFT JOIN runtime_assets a ON a.id = c.asset_id
         LEFT JOIN scan_coverage coverage ON coverage.purl = c.purl
         WHERE c.sbom_id IN ${ACTIVE_SBOMS_SUBQUERY} AND c.ecosystem = ? AND c.canonical_name = ?`,
      )
      .all(eco, canon) as Array<{
      name: string;
      version: string;
      observed: number;
      checked: string | null;
      scope: string;
      relationship: string;
      repo_id: string | null;
      asset_id: string | null;
      repo_name: string | null;
      asset_name: string | null;
    }>;

    const displayName = comps[0]?.name ?? advisories[0]?.packageName ?? name;
    const occurrences = comps.map((c) => {
      const affected =
        Boolean(c.observed) || advisories.some((a) => a.ranges.length === 0 || a.ranges.some((rng) => isVersionInRange(c.version, rng)));
      const status: VerdictStatus = affected ? 'affected' : hasPackageCoverage(eco, c.version, c.checked) ? 'clean' : 'undetermined';
      return {
        status,
        version: c.version,
        scope: c.scope,
        relationship: c.relationship,
        repoId: c.asset_id ? null : c.repo_id,
        repoName: c.asset_id ? null : c.repo_name,
        assetId: c.asset_id,
        assetName: c.asset_name,
        affected,
      };
    });

    return { ecosystem: eco, name: displayName, canonicalName: canon, advisories, occurrences };
  }

  getIndexStats(): {
    counts: {
      repositories: number;
      syntheticRepositories: number;
      runtimeAssets: number;
      sboms: number;
      packages: number;
      cves: number;
      advisories: number;
      kevCves: number;
      incidents: number;
      liveIncidents: number;
      escalations: number;
    };
    hasSyntheticDemo: boolean;
  } {
    const row = this.db
      .prepare(
        `SELECT
           (SELECT COUNT(*) FROM repositories) AS repositories,
           (SELECT COUNT(*) FROM repositories WHERE synthetic_demo = 1) AS syntheticRepositories,
           (SELECT COUNT(*) FROM runtime_assets) AS runtimeAssets,
           (SELECT COUNT(*) FROM sboms) AS sboms,
           (SELECT COUNT(*) FROM (SELECT DISTINCT ecosystem, canonical_name FROM sbom_components WHERE sbom_id IN ${ACTIVE_SBOMS_SUBQUERY})) AS packages,
           (SELECT COUNT(*) FROM cves) AS cves,
           (SELECT COUNT(*) FROM package_advisories) AS advisories,
           (SELECT COUNT(*) FROM cves WHERE cisa_kev = 1) AS kevCves,
           (SELECT COUNT(*) FROM incidents) AS incidents,
           (SELECT COUNT(*) FROM incidents WHERE status = 'live') AS liveIncidents,
           (SELECT COUNT(*) FROM escalations) AS escalations`,
      )
      .get() as Record<string, number>;

    const counts = {
      repositories: row.repositories ?? 0,
      syntheticRepositories: row.syntheticRepositories ?? 0,
      runtimeAssets: row.runtimeAssets ?? 0,
      sboms: row.sboms ?? 0,
      packages: row.packages ?? 0,
      cves: row.cves ?? 0,
      advisories: row.advisories ?? 0,
      kevCves: row.kevCves ?? 0,
      incidents: row.incidents ?? 0,
      liveIncidents: row.liveIncidents ?? 0,
      escalations: row.escalations ?? 0,
    };
    return { counts, hasSyntheticDemo: counts.syntheticRepositories > 0 };
  }
}
