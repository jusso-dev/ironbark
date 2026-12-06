import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { formatStackTable, parseCliArgs, shouldFailGate } from '../src/cli.js';
import { evaluateStack, ingestSbomIntoEstate } from '../src/cve/correlator.js';
import { fetchJsonWithCache, type FetchLike } from '../src/cve/http.js';
import { queryOsvBatch } from '../src/cve/providers/osv.js';
import { parseSbomOrLockfile } from '../src/sbom/parsers.js';
import { compareVersions, isVersionInRange, pickHighestFixedVersion } from '../src/sbom/version.js';
import { toSarifReport } from '../src/server/sarif.js';
import { authenticatedApp as createApp, jsonRes, useTestResources } from './helpers.js';

const { openStore, tempDir } = useTestResources();

describe('1. SPA Static File Path Traversal Protection, Security & Cache Headers', () => {
  it('blocks sibling-prefix path traversal and attaches security + cache headers', async () => {
    const tmpRoot = tempDir('ironbark-spa-');
    const webDir = path.join(tmpRoot, 'web');
    const siblingDir = path.join(tmpRoot, 'web-secret');
    fs.mkdirSync(path.join(webDir, 'assets'), { recursive: true });
    fs.mkdirSync(siblingDir, { recursive: true });
    fs.writeFileSync(path.join(webDir, 'index.html'), '<!doctype html><html><body>INDEX</body></html>');
    fs.writeFileSync(path.join(webDir, 'assets', 'app.js'), 'console.log("ok");');
    fs.writeFileSync(path.join(siblingDir, 'leak.txt'), 'TOP_SECRET');

    const store = openStore();
    const app = createApp(store, { webDir });

    const traversalRes = await app.request('http://localhost/%2e%2e/web-secret/leak.txt');
    expect(traversalRes.status).toBe(200);
    const body = await traversalRes.text();
    expect(body).toContain('INDEX');
    expect(body).not.toContain('TOP_SECRET');
    expect(traversalRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(traversalRes.headers.get('x-frame-options')).toBe('DENY');
    expect(traversalRes.headers.get('referrer-policy')).toBe('no-referrer');

    const assetRes = await app.request('/assets/app.js');
    expect(assetRes.status).toBe(200);
    expect(assetRes.headers.get('cache-control')).toContain('immutable');
  });
});

describe('2. Latest-SBOM Scoping & Lifecycle Management', () => {
  it('removes patched repositories from blast radius while keeping unpatched runtime assets affected', async () => {
    const store = openStore(':memory:', true);

    const before = store.getEstateBlastRadius('CVE-2024-43485');
    expect(before.repositories.some((r) => r.id === 'github:contoso-cloud/payments-gateway-dotnet')).toBe(true);

    const patchedSbom = parseSbomOrLockfile('nuget/System.Text.Json@8.0.5\nnuget/Polly@8.4.1', 'stack.txt');
    const ingested = await ingestSbomIntoEstate(store, patchedSbom, {
      repository: 'contoso-cloud/payments-gateway-dotnet',
      platform: 'github',
      live: false,
    });
    expect(ingested.repository?.affectedComponentCount).toBe(0);

    const after = store.getEstateBlastRadius('CVE-2024-43485');
    expect(after.repositories.some((r) => r.id === 'github:contoso-cloud/payments-gateway-dotnet')).toBe(false);
    expect(after.repositories.some((r) => r.id === 'azure-devops:contoso-secops/entra-sync-worker')).toBe(true);
    expect(after.assets.some((a) => a.id === 'defender-cloud:aks-prod-australiaeast-01')).toBe(true);

    const deleted = store.deleteSbom(ingested.sbom.id);
    expect(deleted).toBe(true);
    expect(store.getSbom(ingested.sbom.id)).toBeNull();
  });
});

describe('3. Strict REST Validation & Safe Query/URI Handling', () => {
  it('validates advisory IDs, connector IDs, SBOM payloads, malformed URIs, and NaN limits', async () => {
    const store = openStore(':memory:', true);
    const app = createApp(store, { webDir: null });

    const badCve = await app.request('/v1/cves/not-a-valid-id');
    expect(badCve.status).toBe(400);

    const badConn = await app.request('/v1/connectors/does-not-exist/sync', { method: 'POST' });
    expect(badConn.status).toBe(404);

    const emptySbom = await app.request('/v1/sboms', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: '' }),
    });
    expect(emptySbom.status).toBe(400);

    const badEncoding = await app.request('/v1/packages/npm/%E0%A4%A');
    expect(badEncoding.status).toBe(400);

    const nanLimit = await app.request('/v1/search?q=System&limit=notanumber');
    expect(nanLimit.status).toBe(200);
    const searchJson = (await nanLimit.json()) as { count: number };
    expect(searchJson.count).toBeGreaterThan(0);

    const delRepo = await app.request('/v1/repositories/github/contoso-cloud/shared-observability-sdk', {
      method: 'DELETE',
    });
    expect(delRepo.status).toBe(200);
    const delRepoAgain = await app.request('/v1/repositories/github/contoso-cloud/shared-observability-sdk', {
      method: 'DELETE',
    });
    expect(delRepoAgain.status).toBe(404);
  });
});

describe('4. HTTP Client ETag Revalidation, Retry, Single-Flight & Cache Pruning', () => {
  it('revalidates expired cache entries with ETag 304, retries transient 503, and deduplicates in-flight calls', async () => {
    const store = openStore();

    // 4a. Retry on transient 503 -> 200
    let attempts = 0;
    const retryFetch: FetchLike = async () => {
      attempts += 1;
      if (attempts === 1) return new Response('unavailable', { status: 503 });
      return jsonRes({ ok: true, attempt: attempts }, 200, { ETag: '"v1"' });
    };
    const r1 = await fetchJsonWithCache<{ ok: boolean; attempt: number }>('https://example.test/retry', {
      store,
      fetchFn: retryFetch,
      retryDelayMs: 1,
      ttlMs: 60_000,
    });
    expect(r1.ok).toBe(true);
    expect(r1.data?.attempt).toBe(2);

    // 4b. Force expiry and verify If-None-Match + 304 Not Modified
    store.db.prepare('UPDATE http_cache SET fetched_at = 0').run();
    let seenIfNoneMatch: string | null = null;
    const etagFetch: FetchLike = async (_url, init) => {
      const headers = new Headers(init?.headers);
      seenIfNoneMatch = headers.get('if-none-match');
      return new Response(null, { status: 304, headers: { ETag: '"v1"' } });
    };
    const r2 = await fetchJsonWithCache<{ ok: boolean; attempt: number }>('https://example.test/retry', {
      store,
      fetchFn: etagFetch,
      ttlMs: 60_000,
    });
    expect(seenIfNoneMatch).toBe('"v1"');
    expect(r2.ok).toBe(true);
    expect(r2.fromCache).toBe(true);
    expect(r2.data?.attempt).toBe(2);

    // 4c. Single-flight deduplication for concurrent identical requests
    let concurrentCalls = 0;
    const slowFetch: FetchLike = async () => {
      concurrentCalls += 1;
      await new Promise((res) => setTimeout(res, 20));
      return jsonRes({ shared: true });
    };
    const [a, b] = await Promise.all([
      fetchJsonWithCache<{ shared: boolean }>('https://example.test/sf', { fetchFn: slowFetch, ttlMs: 0 }),
      fetchJsonWithCache<{ shared: boolean }>('https://example.test/sf', { fetchFn: slowFetch, ttlMs: 0 }),
    ]);
    expect(concurrentCalls).toBe(1);
    expect(a.data?.shared).toBe(true);
    expect(b.data?.shared).toBe(true);

    // 4d. Cache pruning
    store.db.prepare('UPDATE http_cache SET fetched_at = 0').run();
    const pruned = store.pruneHttpCache(1000);
    expect(pruned).toBeGreaterThanOrEqual(1);
  });
});

describe('5. Correlator Single KEV Fetch & OSV Multi-Segment / last_affected Ranges', () => {
  it('extracts multi-segment introduced/fixed and last_affected ranges from OSV', async () => {
    const parsed = parseSbomOrLockfile('npm/demo-pkg@1.4.2', 'stack.txt');
    const mockFetch: FetchLike = async (url) => {
      if (url.includes('querybatch')) {
        return jsonRes({ results: [{ vulns: [{ id: 'GHSA-1111-2222-3333' }] }] });
      }
      if (url.includes('/vulns/GHSA-1111-2222-3333')) {
        return jsonRes({
          id: 'GHSA-1111-2222-3333',
          aliases: ['CVE-2025-12345'],
          summary: 'Multi-branch vulnerability',
          database_specific: { severity: 'HIGH' },
          affected: [
            {
              package: { ecosystem: 'npm', name: 'demo-pkg' },
              ranges: [
                {
                  type: 'SEMVER',
                  events: [
                    { introduced: '1.0.0' },
                    { last_affected: '1.4.5' },
                    { introduced: '2.0.0' },
                    { fixed: '2.1.3' },
                  ],
                },
              ],
            },
          ],
        });
      }
      return jsonRes({}, 404);
    };

    const res = await queryOsvBatch(parsed.components, { fetchFn: mockFetch });
    const advs = res.advisoriesByPurl.get(parsed.components[0]!.purl) ?? [];
    expect(advs).toHaveLength(1);
    expect(advs[0]?.ranges).toEqual(['>= 1.0.0, <= 1.4.5', '>= 2.0.0, < 2.1.3']);
    expect(advs[0]?.fixedVersions).toEqual(['2.1.3']);
  });

  it('fetches CISA KEV catalog once per live evaluateStack run', async () => {
    const store = openStore();
    const parsed = parseSbomOrLockfile('nuget/Newtonsoft.Json@12.0.3\nnpm/lodash@4.17.20', 'stack.txt');
    let kevFetches = 0;

    const mockFetch: FetchLike = async (url) => {
      if (url.includes('cisa.gov')) {
        kevFetches += 1;
        return jsonRes({ vulnerabilities: [{ cveID: 'CVE-2024-21907', dateAdded: '2025-01-01' }] });
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return jsonRes({ results: [{ vulns: [{ id: 'CVE-2024-21907' }] }, { vulns: [{ id: 'CVE-2021-23337' }] }] });
      }
      if (url.includes('api.osv.dev/v1/vulns/CVE-2024-21907')) {
        return jsonRes({
          id: 'CVE-2024-21907',
          summary: 'Newtonsoft',
          affected: [{ package: { ecosystem: 'NuGet', name: 'Newtonsoft.Json' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '13.0.1' }] }] }],
        });
      }
      if (url.includes('api.osv.dev/v1/vulns/CVE-2021-23337')) {
        return jsonRes({
          id: 'CVE-2021-23337',
          summary: 'Lodash',
          affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
        });
      }
      return jsonRes({}, 404);
    };

    const res = await evaluateStack(store, parsed.components, { live: true, fetchFn: mockFetch });
    expect(res.summary.affected).toBe(2);
    expect(kevFetches).toBe(1);
  });
});

describe('6. Enhanced Version Comparison & Range Matching', () => {
  it('supports || OR-ranges, !=, NuGet [exact], PEP 440 pre/post, and safe pickHighestFixedVersion', () => {
    expect(isVersionInRange('1.1.0', '>= 1.0.0 < 1.2.0 || >= 2.0.0 < 2.1.0')).toBe(true);
    expect(isVersionInRange('1.5.0', '>= 1.0.0 < 1.2.0 || >= 2.0.0 < 2.1.0')).toBe(false);
    expect(isVersionInRange('2.0.5', '>= 1.0.0 < 1.2.0 || >= 2.0.0 < 2.1.0')).toBe(true);

    expect(isVersionInRange('1.5.0', '>= 1.0.0, != 1.5.0, < 2.0.0')).toBe(false);
    expect(isVersionInRange('1.5.1', '>= 1.0.0, != 1.5.0, < 2.0.0')).toBe(true);

    expect(isVersionInRange('1.2.3', '[1.2.3]')).toBe(true);
    expect(isVersionInRange('1.2.4', '[1.2.3]')).toBe(false);

    expect(compareVersions('2.31.0a1', '2.31.0b1')).toBe(-1);
    expect(compareVersions('2.31.0rc1', '2.31.0')).toBe(-1);
    expect(compareVersions('2.31.0.post1', '2.31.0')).toBe(1);

    expect(pickHighestFixedVersion(['See vendor advisory', '8.0.5', '8.0.10'])).toBe('8.0.10');
  });
});

describe('7. pnpm-lock.yaml, yarn.lock, SPDX DEPENDENCY_OF & Checksum Extraction', () => {
  it('parses pnpm-lock.yaml v9/v6 with scopes, direct/transitive relationships, _peer suffixes, and integrity hashes', () => {
    const pnpmLock = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      hono:
        specifier: ^4.10.6
        version: 4.10.6
      '@azure/identity':
        specifier: ^4.1.0
        version: 4.1.0_@types+node@22.0.0
    devDependencies:
      vitest:
        specifier: ^4.1.11
        version: 4.1.11(esbuild@0.25.0)

packages:
  hono@4.10.6:
    resolution: {integrity: sha512-honoHash==}
  '@azure/identity@4.1.0':
    resolution: {integrity: sha512-azureHash==}
  vitest@4.1.11:
    resolution: {integrity: sha512-vitestHash==}
  lodash@4.17.20:
    resolution: {integrity: sha512-lodashHash==}
`;
    const parsed = parseSbomOrLockfile(pnpmLock, 'pnpm-lock.yaml');
    expect(parsed.format).toBe('pnpm-lock');
    expect(parsed.components).toHaveLength(4);

    expect(parsed.components.find((c) => c.name === 'hono')).toMatchObject({
      relationship: 'direct',
      scope: 'runtime',
      hashes: { sha512: 'sha512-honoHash==' },
    });
    expect(parsed.components.find((c) => c.name === '@azure/identity')).toMatchObject({
      version: '4.1.0',
      relationship: 'direct',
      scope: 'runtime',
    });
    expect(parsed.components.find((c) => c.name === 'vitest')).toMatchObject({
      relationship: 'direct',
      scope: 'development',
    });
    expect(parsed.components.find((c) => c.name === 'lodash')?.relationship).toBe('transitive');
  });

  it('parses yarn.lock Classic v1 and Berry v2+ (including @patch and @workspace), plus SPDX DEPENDENCY_OF and hashes', () => {
    const yarnV1 = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

"@azure/identity@^4.1.0":
  version "4.1.0"
  integrity sha512-abc123==

lodash@^4.17.20:
  version "4.17.20"
  integrity sha512-def456==
`;
    const pYarn = parseSbomOrLockfile(yarnV1, 'yarn.lock');
    expect(pYarn.format).toBe('yarn-lock');
    expect(pYarn.components).toHaveLength(2);
    expect(pYarn.components.find((c) => c.name === '@azure/identity')?.version).toBe('4.1.0');
    expect(pYarn.components.find((c) => c.name === 'lodash')?.hashes?.sha512).toBe('sha512-def456==');

    const yarnBerry = `__metadata:
  version: 8

"my-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-app@workspace:."

"lodash@npm:^4.17.20":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"
  checksum: 10c0/deadbeef

"@scope/pkg@patch:@scope/pkg@npm%3A1.2.3#./fix.patch":
  version: 1.2.3
  resolution: "@scope/pkg@patch:@scope/pkg@npm%3A1.2.3#./fix.patch"
`;
    const pBerry = parseSbomOrLockfile(yarnBerry, 'yarn.lock');
    expect(pBerry.format).toBe('yarn-lock');
    expect(pBerry.components).toHaveLength(2);
    expect(pBerry.components.find((c) => c.name === 'lodash')?.version).toBe('4.17.20');
    expect(pBerry.components.find((c) => c.name === '@scope/pkg')?.version).toBe('1.2.3');

    const spdx = JSON.stringify({
      spdxVersion: 'SPDX-2.3',
      SPDXID: 'SPDXRef-DOCUMENT',
      documentDescribes: ['SPDXRef-Root'],
      packages: [
        { SPDXID: 'SPDXRef-Root', name: 'my-app', versionInfo: '1.0.0' },
        {
          SPDXID: 'SPDXRef-Pkg',
          name: 'lodash',
          versionInfo: '4.17.20',
          checksums: [{ algorithm: 'SHA256', checksumValue: 'deadbeef' }],
          externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.20' }],
        },
      ],
      relationships: [
        { spdxElementId: 'SPDXRef-Pkg', relationshipType: 'DEPENDENCY_OF', relatedSpdxElement: 'SPDXRef-Root' },
      ],
    });
    const pSpdx = parseSbomOrLockfile(spdx, 'bom.spdx.json');
    expect(pSpdx.components[0]?.relationship).toBe('direct');
    expect(pSpdx.components[0]?.hashes?.sha256).toBe('deadbeef');
  });
});

describe('8. CLI Flag Parsing, CI Exit-Code Gates & Table Formatting', () => {
  it('handles boolean flags before positionals, --flag=value, CI gates, and table output', async () => {
    const parsed = parseCliArgs(['--offline', 'manifest.spdx.json', '--format=sarif', '--fail-on=high', '--fail-on-kev', '-p', '9000']);
    expect(parsed.positional).toEqual(['manifest.spdx.json']);
    expect(parsed.flags.offline).toBe(true);
    expect(parsed.flags.format).toBe('sarif');
    expect(parsed.flags['fail-on']).toBe('high');
    expect(parsed.flags['fail-on-kev']).toBe(true);
    expect(parsed.flags.port).toBe('9000');

    const store = openStore(':memory:', true);
    const comps = parseSbomOrLockfile('nuget/System.Text.Json@8.0.4\ngolang/github.com/opencontainers/runc@1.1.11', 's.txt').components;
    const evalRes = await evaluateStack(store, comps, { live: false });

    expect(shouldFailGate(evalRes, { failOn: 'critical' }).failed).toBe(true);
    expect(shouldFailGate(evalRes, { failOnKev: true }).failed).toBe(true);

    const uncachedEval = await evaluateStack(store, parseSbomOrLockfile('nuget/Serilog.AspNetCore@8.0.1', 's.txt').components, { live: false });
    expect(shouldFailGate(uncachedEval, { failOn: 'low', failOnKev: true }).exitCode).toBe(3);

    const table = formatStackTable(evalRes);
    expect(table).toContain('PACKAGE');
    expect(table).toContain('System.Text.Json');
    expect(table).toContain('CVE-2024-21626[KEV]');
  });
});

describe('9. MCP Resources, Batch JSON-RPC, Validation & SARIF Fingerprints/helpUri', () => {
  it('supports MCP resources/list, resources/read, batch requests, and SARIF fingerprints + accurate helpUri', async () => {
    const store = openStore(':memory:', true);
    const app = createApp(store, { webDir: null });

    const batchRes = await app.request('/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify([
        { jsonrpc: '2.0', id: 1, method: 'resources/list' },
        { jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'ironbark://index' } },
        { jsonrpc: '2.0', id: 3, method: 'resources/read', params: { uri: 'ironbark://missing' } },
      ]),
    });
    expect(batchRes.status).toBe(200);
    const batchJson = (await batchRes.json()) as Array<{
      id: number;
      result?: { resources?: Array<{ uri: string }>; contents?: Array<{ text: string }> };
      error?: { code: number };
    }>;
    expect(batchJson).toHaveLength(3);
    expect(batchJson[0]?.result?.resources?.length).toBe(5);
    expect(batchJson[0]?.result?.resources?.some((r) => r.uri === 'ironbark://sentinel')).toBe(true);
    expect(batchJson[1]?.result?.contents?.[0]?.text).toContain('Ironbark');
    expect(batchJson[2]?.error?.code).toBe(-32002);

    const invalidReq = await app.request('/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 9 }),
    });
    const invalidJson = (await invalidReq.json()) as { error: { code: number } };
    expect(invalidJson.error.code).toBe(-32600);

    const comps = parseSbomOrLockfile('nuget/System.Text.Json@8.0.4\nnpm/lodash@4.17.20', 'sbom.json').components;
    const evalRes = await evaluateStack(store, comps, { live: false });
    const sarif = toSarifReport(evalRes, 'sbom.json') as {
      runs: Array<{
        tool: { driver: { rules: Array<{ id: string; helpUri?: string }> } };
        results: Array<{ ruleId: string; partialFingerprints?: Record<string, string> }>;
      }>;
    };
    const rules = sarif.runs[0]!.tool.driver.rules;
    const msrcRule = rules.find((r) => r.id === 'CVE-2024-43485');
    const lodashRule = rules.find((r) => r.id === 'CVE-2021-23337');
    expect(msrcRule?.helpUri).toBe('https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43485');
    expect(lodashRule?.helpUri).toBe('https://nvd.nist.gov/vuln/detail/CVE-2021-23337');
    for (const res of sarif.runs[0]!.results) {
      expect(res.partialFingerprints?.primaryLocationLineHash).toMatch(/^[a-f0-9]{32}$/);
    }
  });
});
