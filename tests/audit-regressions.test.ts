import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { IronbarkStore, openDatabase } from '../src/db/database.js';
import { seedEnterpriseDemo } from '../src/db/seed.js';
import { createApp } from '../src/server/app.js';
import { correlateCve, evaluateStack, ingestSbomIntoEstate, recomputeEstateScores } from '../src/cve/correlator.js';
import { syncCisaKev } from '../src/cve/providers/kev.js';
import { syncDefenderXdr } from '../src/connectors/defender-xdr.js';
import { shouldFailGate } from '../src/cli.js';
import { parseSbomOrLockfile as parse } from '../src/sbom/parsers.js';
import { toSarifReport } from '../src/server/sarif.js';
import type { PackageAdvisory } from '../src/types.js';

const stores: IronbarkStore[] = [];
const tempDirs: string[] = [];
function store(path = ':memory:') {
  const db = new IronbarkStore(path);
  stores.push(db);
  return db;
}
function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'ironbark-audit-'));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const db of stores.splice(0)) db.close();
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  vi.unstubAllEnvs();
});
const json = (data: unknown, status = 200) => Response.json(data, { status });
const read = { Authorization: 'Bearer fixture-reader' };
const admin = { Authorization: 'Bearer fixture-admin' };
const repository = 'contoso-cloud/payments-gateway-dotnet';
const repoId = 'github:' + repository;

describe('HTTP access', () => {
  it('protects the SPA, API and batch MCP with one credential boundary', async () => {
    const db = store();
    const fetchFn = vi.fn(async () => json({}, 500));
    const app = createApp(db, { access: { adminToken: 'fixture-admin', readToken: 'fixture-reader' }, fetchFn });
    expect((await app.request('/healthz')).status).toBe(200);
    for (const path of ['/', '/v1/index', '/mcp']) expect((await app.request(path)).status).toBe(401);
    expect((await app.request('/v1/index', { headers: read })).status).toBe(200);
    expect((await app.request('/v1/index', { headers: { Authorization: 'Basic ' + Buffer.from('ironbark:fixture-admin').toString('base64') } })).status).toBe(200);
    expect((await app.request('/v1/index', { headers: { ...admin, Origin: 'https://foreign.example' } })).status).toBe(403);
    expect((await app.request('/v1/sboms/example', { method: 'DELETE', headers: read })).status).toBe(403);
    expect((await app.request('/v1/cves/CVE-2099-12345', { headers: read })).status).toBe(404);
    const batch = ['sync_connector', 'estate_blast_radius'].map((name, id) => ({
      jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: { connector: 'kev', cve_id: 'CVE-2099-12345' } },
    }));
    const response = await app.request('/mcp', { method: 'POST', headers: read, body: JSON.stringify(batch) });
    const items = await response.json();
    expect(items[0].result.isError).toBe(true);
    expect(items[1].result.isError).toBeUndefined();
    expect(fetchFn).not.toHaveBeenCalled();
    expect(() => createApp(db, { access: { adminToken: '' } })).toThrow();
  });
});

describe('Evidence and CI', () => {
  it('keeps every batch hit beyond the detail budget', async () => {
    const components = parse(Array.from({ length: 46 }, (_, i) => 'npm/example' + i + '@1.0.0').join('\n')).components;
    const result = await evaluateStack(store(), components, { live: true, fetchFn: async url => {
      if (url.endsWith('/querybatch')) return json({ results: components.map((_, i) => ({ vulns: [{ id: 'TEST-' + i }] })) });
      if (url.includes('/vulns/')) return json({ id: url.split('/').pop(), database_specific: { severity: 'LOW' } });
      if (url.endsWith('/check')) return json({ checked: components.length, affected: [] });
      if (url.endsWith('/stack')) return json({ items: components.map(c => ({ input: 'npm/' + c.name + '@1.0.0', status: 'clean' })) });
      return json({}, 404);
    } });
    expect(result.summary).toMatchObject({ affected: 46, clean: 0 });
    expect(result.items.find(c => c.name === 'example45')).toMatchObject({ status: 'affected', incompleteSources: ['osv'] });
    expect(shouldFailGate(result, { failOn: 'critical' }).exitCode).toBe(3);
  });

  it('returns an incomplete CLI/SARIF result on provider outage and preserves the active snapshot', async () => {
    const db = store();
    const parsed = parse('npm/sample@1.0.0');
    const initial = await ingestSbomIntoEstate(db, parsed, { repository: 'org/r' });
    const fetchFn = async () => json({}, 500);
    await expect(ingestSbomIntoEstate(db, parsed, { repository: 'org/r', live: true, fetchFn })).rejects.toThrow('Incomplete');
    expect(db.getRepository('upload:org/r')?.latestSbomId).toBe(initial.sbom.id);
    const res = await evaluateStack(db, parsed.components, { live: true, fetchFn });
    expect(res.summary.undetermined).toBe(1);
    expect(res.checkedDatabases).toEqual([]);
    expect(toSarifReport(res)).toMatchObject({ runs: [{ invocations: [{ executionSuccessful: false }] }] });
    const dir = tempDir();
    const input = join(dir, 'stack.txt');
    writeFileSync(input, 'npm/sample@1.0.0');
    const result = spawnSync(process.execPath, ['--import', 'tsx', '--import',
      'data:text/javascript,globalThis.fetch=async()=>new Response(null,{status:500})',
      'src/cli.ts', 'scan', input, '--fail-on', 'high', '--format', 'json'], {
      encoding: 'utf8', env: { ...process.env, VITEST: '', IRONBARK_DB_PATH: join(dir, 'test.db') },
    });
    expect(result.status, result.stderr).toBe(3);
    expect(JSON.parse(result.stdout).complete).toBe(false);
  });

  it('distinguishes a verified cached negative from an unqueried version', async () => {
    const db = store();
    const component = parse('npm/widget@1.0').components;
    const cold = await evaluateStack(db, component);
    expect(cold.items[0]?.status).toBe('undetermined');
    const fetchFn = async (url: string) => {
      if (url.endsWith('/querybatch')) return json({ results: [{}] });
      if (url.endsWith('/check')) return json({ checked: 1, affected: [] });
      if (url.endsWith('/stack')) return json({ items: [{ input: 'npm/widget@1.0', status: 'clean' }] });
      if (url.includes('cisa.gov')) return json({ vulnerabilities: [{ cveID: 'CVE-2099-11111' }] });
      return json({}, 404);
    };
    expect((await evaluateStack(db, component, { live: true, fetchFn })).complete).toBe(true);
    const cached = await evaluateStack(db, component);
    expect(cached.items[0]?.status).toBe('clean');
    expect(shouldFailGate(cached, { failOnKev: true, failOn: 'high' }).failed).toBe(false);
    expect((await evaluateStack(db, parse('npm/widget@2.0').components)).complete).toBe(false);
  });

  it('keeps offline cache misses local', async () => {
    const db = store();
    const fetchFn = vi.fn(async () => json({}, 500));
    await expect(correlateCve(db, 'CVE-2099-12345', { live: false, fetchFn })).rejects.toThrow('No cached record');
    expect(db.getCve('CVE-2099-12345')).toBeNull();
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

describe('Snapshot lifecycle', () => {
  it('rejects malformed inventory, permits a valid empty inventory, and restores the predecessor on delete', async () => {
    const db = store();
    seedEnterpriseDemo(db);
    const previous = db.getRepository(repoId)!;
    const app = createApp(db, { access: { adminToken: 'fixture-admin' } });
    const upload = (content: string) => app.request('/v1/sboms', { method: 'POST', headers: admin,
      body: JSON.stringify({ platform: 'github', repository, filename: 'manifest.spdx.json', content }) });
    expect((await upload('{"spdxVersion":')).status).toBe(400);
    expect(db.getRepository(repoId)).toEqual(previous);
    const empty = await upload('{"spdxVersion":"SPDX-2.3","packages":[]}');
    expect(empty.status).toBe(201);
    expect(db.getRepository(repoId)?.componentCount).toBe(0);
    const { sbom } = await empty.json();
    expect(db.deleteSbom(sbom.id)).toBe(true);
    const repo = db.getRepository(repoId)!;
    expect(repo.latestSbomId).toBe(previous.latestSbomId);
    const restored = await evaluateStack(db, db.getSbomComponents(repo.latestSbomId!));
    expect(repo.affectedComponentCount).toBe(restored.summary.affected);
    expect(repo.affectedComponentCount).toBeGreaterThan(0);
    db.db.exec("CREATE TRIGGER fail_insert BEFORE INSERT ON sbom_components BEGIN SELECT RAISE(ABORT,'simulated failure'); END");
    await expect(ingestSbomIntoEstate(db, parse('npm/sample@1'), { repository, platform: 'github' })).rejects.toThrow('simulated failure');
    expect(db.getRepository(repoId)).toEqual(repo);
    expect(db.listSboms({ repoId })).toHaveLength(1);
  });

  it('preserves per-machine CVEs across incomplete pages and retires them on confirmed remediation', async () => {
    const db = store();
    vi.stubEnv('DEFENDER_ACCESS_TOKEN', 'fixture');
    let failPage = false;
    let remediated = false;
    const fetchFn = async (url: string) => {
      if (url.includes('/machines?')) return json({ value: [{ id: 'M', osPlatform: 'Windows' }] });
      if (url.endsWith('page=2')) return failPage ? json({}, 403) : json({ value: remediated ? [] :
        [{ machineId: 'M', cveId: 'CVE-2099-12345', productName: 'widget', productVersion: '1.0', severity: 'High' }] });
      return json({ value: [], '@odata.nextLink': '/api/vulnerabilities/machinesVulnerabilities?page=2' });
    };
    const id = 'defender-xdr:M';
    expect((await syncDefenderXdr(db, { fetchFn })).status).toBe('success');
    const previous = db.listSboms({ assetId: id })[0]!;
    expect(db.getEstateBlastRadius('CVE-2099-12345').assets[0]?.id).toBe(id);
    expect(db.getPackageDetail('windows', 'widget').occurrences[0]?.affected).toBe(true);
    expect(db.listPackages({ status: 'affected' })[0]?.name).toBe('widget');
    await recomputeEstateScores(db);
    expect(db.getRuntimeAsset(id)?.affectedComponentCount).toBe(1);
    failPage = true;
    expect((await syncDefenderXdr(db, { fetchFn })).status).toBe('partial');
    expect(db.listSboms({ assetId: id })[0]?.id).toBe(previous.id);
    failPage = false;
    remediated = true;
    await syncDefenderXdr(db, { fetchFn });
    expect(db.getEstateBlastRadius('CVE-2099-12345').assets).toEqual([]);
    expect(db.getRuntimeAsset(id)?.affectedComponentCount).toBe(0);
    db.deleteSbom(db.listSboms({ assetId: id })[0]!.id);
    expect(db.getRuntimeAsset(id)?.affectedComponentCount).toBe(1);
  });
});

describe('Persistence and maintenance', () => {
  it('retains provider ranges and multiple exact-version observations through reopen', async () => {
    const file = join(tempDir(), 'estate.db');
    const db = store(file);
    const adv: PackageAdvisory = { advisoryId: 'GHSA-example', cveId: null, aliases: [], ecosystem: 'nuget',
      source: 'osv', packageName: 'Newtonsoft.Json', canonicalName: 'newtonsoft.json', title: 'example',
      severity: 'high', cvssScore: null, ranges: ['< 13.0.1'], fixedVersions: [], malicious: false, publishedAt: null, url: null };
    db.upsertPackageAdvisory(adv);
    for (const ver of ['12.0.3', '12.0.4', '12.0.3']) db.upsertPackageAdvisory({ ...adv, source: 'cvenow', ranges: ['= ' + ver] });
    const reopened = store(file);
    expect(reopened.findAdvisoriesForPackage('nuget', 'Newtonsoft.Json')).toHaveLength(3);
    expect((await evaluateStack(reopened, parse('nuget/Newtonsoft.Json@12.0.2').components)).items[0]?.status).toBe('affected');
  });

  it('migrates legacy FTS rows, preserves row IDs and rehydrates lost range evidence on live scan', async () => {
    const file = join(tempDir(), 'old.db');
    const old = openDatabase(file);
    old.exec(`INSERT INTO search_index VALUES('package','npm/widget','Old name','fixture','widget');
      INSERT INTO package_advisories VALUES('GHSA-EXAMPLE:npm:widget','GHSA-example',NULL,'[]','osv','npm','widget',
      'widget','example','high',NULL,'["= 1.0"]','[]',0,NULL,NULL)`);
    old.close();
    const db = store(file);
    expect(db.search('widget')).toHaveLength(1);
    const parsed = parse('npm/widget@1.1');
    const before = await evaluateStack(db, parsed.components);
    expect(before.items[0]?.status).toBe('undetermined');
    const result = await evaluateStack(db, parsed.components, { live: true, fetchFn: async (url, init) => {
      if (url.endsWith('/querybatch')) return json({ results: JSON.parse(String(init?.body)).queries.map((q: { version: string }) =>
        q.version === '1.0' ? { vulns: [{ id: 'GHSA-example' }] } : {}) });
      if (url.endsWith('/vulns/GHSA-example')) return json({ id: 'GHSA-example', database_specific: { severity: 'HIGH' },
        affected: [{ package: { ecosystem: 'npm', name: 'widget' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '2.0' }] }] }] });
      if (url.endsWith('/check')) return json({ checked: 2, affected: [] });
      if (url.endsWith('/stack')) return json({ items: ['1.0', '1.1'].map(v => ({ input: 'npm/widget@' + v, status: 'clean' })) });
      return json({}, 404);
    } });
    expect(result.items[0]?.status).toBe('affected');
    expect(db.pendingAdvisoryVersions('npm', 'widget')).toEqual([]);
    const previous = db.db.prepare("SELECT rowid FROM search_index WHERE search_index MATCH 'widget'").get();
    await ingestSbomIntoEstate(db, parsed);
    expect(db.db.prepare("SELECT rowid FROM search_index WHERE search_index MATCH 'widget'").get()).toEqual(previous);
    expect(db.search('widget')).toHaveLength(1);
    expect(db.search('Old')).toEqual([]);
    expect(store(file).pendingAdvisoryVersions('npm', 'widget')).toEqual([]);
  });

  it('refreshes KEV and risk beyond display limits', async () => {
    const db = store();
    seedEnterpriseDemo(db);
    const base = db.listCves()[0]!;
    const target = 'CVE-2099-10251';
    for (let i = 0; i < 252; i++) db.upsertCve({ ...base, cveId: 'CVE-2099-' + (10000 + i),
      cisaKev: false, severity: i === 251 ? 'low' : 'critical' });
    const sync = await syncCisaKev(db, { fetchFn: async () => json({ vulnerabilities: [{ cveID: target }] }) });
    expect(sync).toMatchObject({ total: 1, matched: 1, updated: 1, skipped: 0 });
    expect(db.getCve(target)?.cisaKev).toBe(true);
    const original = db.getRepository(repoId)!;
    for (let i = 0; i < 201; i++) db.upsertRepository({ ...original, id: 'repo-' + i, riskScore: 99, fullName: 'org/' + i });
    db.upsertRepository({ ...original, riskScore: 0 });
    await recomputeEstateScores(db);
    expect(db.getRepository(repoId)?.riskScore).toBeGreaterThan(0);
  });
});
