import fs from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it, vi } from 'vitest';
import { syncAzureDevOps } from '../src/connectors/azure-devops.js';
import { syncDefenderDevOps } from '../src/connectors/defender-devops.js';
import { syncGitHubRepository } from '../src/connectors/github.js';
import {
  buildSentinelLogsPayload,
  buildSentinelWatchlistCsv,
  pushSentinelLogs,
  pushToSentinel,
  syncSentinel,
} from '../src/connectors/sentinel.js';
import { parseMsdoSarif } from '../src/sbom/parsers.js';
import { createApp } from '../src/server/app.js';
import { toSarifReport } from '../src/server/sarif.js';
import { useTestResources } from './helpers.js';

const { openStore } = useTestResources();
const makeSeededStore = () => openStore(':memory:', true);

describe('Microsoft Sentinel Integration (Pull, Push, Exports, Auth & ARM Content Pack)', () => {
  it('builds Watchlist CSV and DCR Logs payload offline', () => {
    const store = makeSeededStore();

    const wl = buildSentinelWatchlistCsv(store);
    expect(wl.itemsSearchKey).toBe('CveId');
    expect(wl.rowCount).toBeGreaterThan(0);
    expect(wl.csv).toContain('CveId,Severity,CvssScore');
    expect(wl.csv).toContain('CVE-2024-43485');

    const logs = buildSentinelLogsPayload(store);
    expect(logs.length).toBeGreaterThan(0);
    expect(logs[0]).toMatchObject({ TimeGenerated: expect.any(String), CveId: expect.any(String) });
  });

  it('pulls Sentinel Incidents (paginated) + Log Analytics KQL alerts and pushes DCR gzip logs & Watchlists', async () => {
    const store = makeSeededStore();
    vi.stubEnv('SENTINEL_TENANT_ID', 'tenant-1');
    vi.stubEnv('SENTINEL_CLIENT_ID', 'client-1');
    vi.stubEnv('SENTINEL_CLIENT_SECRET', 'secret-1');
    vi.stubEnv('SENTINEL_SUBSCRIPTION_ID', 'sub-1');
    vi.stubEnv('SENTINEL_RESOURCE_GROUP', 'rg-secops');
    vi.stubEnv('SENTINEL_WORKSPACE_NAME', 'law-secops');
    vi.stubEnv('SENTINEL_WORKSPACE_ID', 'ws-guid-1');
    vi.stubEnv('SENTINEL_DCE_ENDPOINT', 'https://dce-ironbark.eastus-1.ingest.monitor.azure.com');
    vi.stubEnv('SENTINEL_DCR_IMMUTABLE_ID', 'dcr-1234567890abcdef1234567890abcdef');

    let dcrGzipDecodedCount = 0;
    let watchlistPutCalled = false;

    const fetchFn = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes('/oauth2/v2.0/token')) {
        return Response.json({ access_token: 'mock-entra-token' });
      }
      if (url.includes('/providers/Microsoft.SecurityInsights/incidents') && !url.includes('page=2')) {
        return Response.json({
          value: [
            {
              name: 'inc-guid-1',
              properties: {
                title: 'Suspicious exploitation attempt targeting CVE-2024-43485',
                description: 'Detected on payments-gateway-dotnet',
                severity: 'High',
                status: 'Active',
                incidentNumber: 401,
                createdTimeUtc: '2026-06-01T10:00:00Z',
                labels: [{ labelName: 'KEV' }],
                additionalData: { alertProductNames: ['Microsoft Defender for Cloud'], tactics: ['InitialAccess'] },
              },
            },
          ],
          nextLink: 'https://management.azure.com/subscriptions/sub-1/resourceGroups/rg-secops/providers/Microsoft.OperationalInsights/workspaces/law-secops/providers/Microsoft.SecurityInsights/incidents?api-version=2024-09-01&page=2',
        });
      }
      if (url.includes('page=2')) {
        return Response.json({ value: [] });
      }
      if (url.includes('api.loganalytics.azure.com/v1/workspaces/ws-guid-1/query')) {
        return Response.json({
          tables: [
            {
              columns: [
                { name: 'SystemAlertId' },
                { name: 'AlertName' },
                { name: 'AlertSeverity' },
                { name: 'ProviderName' },
                { name: 'MatchedCves' },
                { name: 'TimeGenerated' },
              ],
              rows: [
                ['alert-99', 'Azure Identity Exploit Attempt CVE-2024-35255', 'High', 'Microsoft Defender XDR', ['CVE-2024-35255'], '2026-06-01T11:00:00Z'],
              ],
            },
          ],
        });
      }
      if (url.includes('.ingest.monitor.azure.com/dataCollectionRules/')) {
        expect(init?.headers && (init.headers as Record<string, string>)['Content-Encoding']).toBe('gzip');
        const unzipped = gunzipSync(init?.body as Buffer).toString('utf8');
        const parsed = JSON.parse(unzipped) as unknown[];
        dcrGzipDecodedCount += parsed.length;
        return new Response(null, { status: 204 });
      }
      if (url.includes('/providers/Microsoft.SecurityInsights/watchlists/')) {
        const body = JSON.parse(String(init?.body)) as { properties: { itemsSearchKey: string; numberOfLinesToSkip: number; rawContent: string } };
        expect(body.properties.itemsSearchKey).toBe('CveId');
        expect(body.properties.numberOfLinesToSkip).toBe(0);
        expect(body.properties.rawContent).toContain('CVE-2024-43485');
        watchlistPutCalled = true;
        return Response.json({ name: 'IronbarkEstateVulnerabilities' }, { status: 200 });
      }
      return Response.json({}, { status: 404 });
    });

    const syncRes = await syncSentinel(store, { fetchFn });
    expect(syncRes.status).toBe('success');
    expect(syncRes.synced).toBe(2);

    const sentinelIncidents = store.listIncidents({ source: 'sentinel', inEstate: true });
    expect(sentinelIncidents.length).toBe(2);
    expect(sentinelIncidents.some((i) => i.cveIds.includes('CVE-2024-43485'))).toBe(true);

    const pushRes = await pushToSentinel(store, { target: 'all', fetchFn });
    expect(pushRes.ok).toBe(true);
    expect(dcrGzipDecodedCount).toBeGreaterThan(0);
    expect(watchlistPutCalled).toBe(true);

    // Reject non-Azure DCE endpoint SSRF attempt
    vi.stubEnv('SENTINEL_DCE_ENDPOINT', 'https://evil.example.com');
    await expect(pushSentinelLogs(store, { fetchFn })).rejects.toThrow(/Invalid Sentinel DCE endpoint/);
  });

  it('enforces read vs admin authorization on Sentinel REST endpoints and MCP sentinel_export', async () => {
    const store = makeSeededStore();
    const app = createApp(store, { access: { adminToken: 'admin-tok', readToken: 'read-tok' }, webDir: null });
    const readHdr = { Authorization: 'Bearer read-tok' };
    const adminHdr = { Authorization: 'Bearer admin-tok' };

    // Read token can export Watchlist CSV and DCR logs preview
    expect((await app.request('/v1/sentinel/watchlist', { headers: readHdr })).status).toBe(200);
    expect((await app.request('/v1/sentinel/watchlist.md', { headers: readHdr })).status).toBe(200);
    expect((await app.request('/v1/sentinel/logs', { headers: readHdr })).status).toBe(200);

    // Read token cannot push live to Sentinel
    expect((await app.request('/v1/sentinel/push', { method: 'POST', headers: readHdr, body: JSON.stringify({ target: 'all' }) })).status).toBe(403);

    // MCP read role can call sentinel_export (offline), but is rejected when push=true
    const mcpReadOk = await app.request('/mcp', {
      method: 'POST',
      headers: readHdr,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sentinel_export', arguments: { artifact: 'watchlist' } } }),
    });
    const mcpReadOkJson = (await mcpReadOk.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
    expect(mcpReadOkJson.result.isError).toBeUndefined();
    expect(mcpReadOkJson.result.content[0]?.text).toContain('CveId,Severity,CvssScore');

    const mcpReadDenied = await app.request('/mcp', {
      method: 'POST',
      headers: readHdr,
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'sentinel_export', arguments: { push: true } } }),
    });
    const mcpReadDeniedJson = (await mcpReadDenied.json()) as { result: { isError?: boolean } };
    expect(mcpReadDeniedJson.result.isError).toBe(true);

    // OpenAPI spec documents active Sentinel endpoints
    const openapiRes = await app.request('/v1/openapi.json', { headers: adminHdr });
    const openapi = (await openapiRes.json()) as { paths: Record<string, unknown> };
    expect(openapi.paths['/v1/sentinel/watchlist']).toBeDefined();
    expect(openapi.paths['/v1/sentinel/logs']).toBeDefined();
    expect(openapi.paths['/v1/sentinel/push']).toBeDefined();
  });

  it('ships valid JSON ARM templates in examples/sentinel/', () => {
    const root = path.resolve(process.cwd(), 'examples/sentinel');
    for (const file of ['dcr-ironbark-custom-table.json', 'analytic-rules-ironbark.json', 'playbook-enrich-incident.json']) {
      const parsed = JSON.parse(fs.readFileSync(path.join(root, file), 'utf8')) as { $schema: string; resources: unknown[] };
      expect(parsed.$schema).toContain('deploymentTemplate.json');
      expect(Array.isArray(parsed.resources) && parsed.resources.length > 0).toBe(true);
    }
    const kql = fs.readFileSync(path.join(root, 'hunting-queries.kql'), 'utf8');
    expect(kql).toContain('IronbarkFindings_CL');
    expect(kql).toContain('DeviceTvmSoftwareVulnerabilities');
  });
});

describe('Azure DevOps (Entra ID & GHAzDO), Defender for Cloud (ARG Pagination) & GitHub Pagination', () => {
  it('syncs Azure DevOps via Entra ID OAuth, paginates projects, and tallies GHAzDO alerts (redacting secrets)', async () => {
    const store = makeSeededStore();
    vi.stubEnv('AZDO_ORG_URL', 'https://dev.azure.com/contoso-eng');
    vi.stubEnv('AZDO_TENANT_ID', 'tenant-1');
    vi.stubEnv('AZDO_CLIENT_ID', 'client-1');
    vi.stubEnv('AZDO_CLIENT_SECRET', 'secret-1');
    vi.stubEnv('AZDO_PROJECT', '');
    vi.stubEnv('AZDO_PAT', '');

    const fetchFn = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes('/oauth2/v2.0/token')) {
        expect(String(init?.body)).toContain('499b84ac-1321-427f-aa17-267ca6975798');
        return Response.json({ access_token: 'azdo-entra-bearer' });
      }
      if (url.includes('/_apis/projects?')) {
        return Response.json({ value: [{ name: 'CorePlatform' }] });
      }
      if (url.includes('/_apis/git/repositories?')) {
        return Response.json({ value: [{ id: 'repo-1', name: 'billing-api', defaultBranch: 'refs/heads/main' }] });
      }
      if (url.includes('advsec.dev.azure.com') && !url.includes('continuationToken=tok2')) {
        return Response.json(
          {
            value: [
              { id: 1, alertType: 'dependency', state: 'active', severity: 'high' },
              { id: 2, alertType: 'secret', state: 'active', severity: 'critical', title: 'DO_NOT_STORE_SECRET' },
            ],
          },
          { headers: { 'x-ms-continuationtoken': 'tok2' } },
        );
      }
      if (url.includes('advsec.dev.azure.com') && url.includes('continuationToken=tok2')) {
        return Response.json({
          value: [{ id: 3, alertType: 'code', state: 'active', severity: 'medium' }],
        });
      }
      return Response.json({}, { status: 404 });
    });

    const res = await syncAzureDevOps(store, { fetchFn });
    expect(res.status).toBe('success');
    expect(res.synced).toBe(1);

    const repo = store.getRepository('azure-devops:contoso-eng/billing-api');
    expect(repo).not.toBeNull();
    expect(repo?.defenderPosture.ghazdoEnabled).toBe(true);
    expect(repo?.defenderPosture.dependabotAlerts).toBe(1);
    expect(repo?.defenderPosture.codeScanningAlerts).toBe(1);
    expect(repo?.defenderPosture.secretScanningAlerts).toBe(1);
    expect(JSON.stringify(repo)).not.toContain('DO_NOT_STORE_SECRET');
  });

  it('paginates Defender for Cloud ARG via $skipToken, extracts ACR CVEs, and updates DevOps repo posture', async () => {
    const store = makeSeededStore();
    vi.stubEnv('AZURE_ACCESS_TOKEN', 'arm-token');
    vi.stubEnv('AZURE_SUBSCRIPTION_ID', 'sub-1');

    const fetchFn = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes('Microsoft.ResourceGraph/resources')) {
        const body = JSON.parse(String(init?.body)) as { options?: { $skipToken?: string } };
        if (!body.options?.$skipToken) {
          return Response.json({
            data: [
              {
                id: 'sub-1',
                name: 'finding-iac-1',
                displayName: 'Terraform storage public access',
                severity: 'High',
                category: 'Infrastructure as Code',
                resourceId: '/subscriptions/sub-1/providers/Microsoft.Security/securityConnectors/gh-conn/devops/default/gitHubOwners/contoso-cloud/repos/payments-gateway-dotnet',
              },
            ],
            $skipToken: 'page-2-token',
          });
        }
        return Response.json({
          data: [
            {
              id: 'sub-2',
              name: 'cve-finding-1',
              displayName: 'Critical .NET vulnerability CVE-2024-43485',
              severity: 'Critical',
              category: 'Vulnerabilities',
              resourceId: '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/contosoacr',
              assessedResourceType: 'ContainerRegistryVulnerability',
              imageDigest: 'sha256:abcdef123456',
              repositoryName: 'payments-gateway-dotnet',
              softwareName: 'System.Text.Json',
              softwareVersion: '8.0.4',
              cve: [{ title: 'CVE-2024-43485', link: 'https://nvd.nist.gov/vuln/detail/CVE-2024-43485' }],
            },
          ],
        });
      }
      return Response.json({}, { status: 404 });
    });

    const res = await syncDefenderDevOps(store, { fetchFn, liveCveCheck: false });
    expect(res.status).toBe('success');

    const repo = store.getRepository('github:contoso-cloud/payments-gateway-dotnet');
    expect(repo?.defenderPosture.connectorConfigured).toBe(true);

    const acrAsset = store.getRuntimeAsset('acr:payments-gateway-dotnet');
    expect(acrAsset).not.toBeNull();
    expect(acrAsset?.source).toBe('acr');
    expect(acrAsset?.imageDigest).toBe('sha256:abcdef123456');
    expect(acrAsset?.linkedRepoId).toBe('github:contoso-cloud/payments-gateway-dotnet');
    expect(acrAsset?.worstSeverity).toBe('critical');
    expect(store.getEstateBlastRadius('CVE-2024-43485').assets.some((a) => a.id === 'acr:payments-gateway-dotnet')).toBe(true);
  });

  it('paginates GitHub GHAS alert counts via Link header and enriches SARIF v2.1.0 help.markdown + MSDO IaC counts', async () => {
    const store = makeSeededStore();
    const fetchFn = vi.fn(async (url: string) => {
      if (url === 'https://api.github.com/repos/acme/app') {
        return Response.json({ html_url: 'https://github.com/acme/app', default_branch: 'main', private: true, language: 'TypeScript', stargazers_count: 5 });
      }
      if (url.includes('/dependency-graph/sbom')) {
        return Response.json({ sbom: { spdxVersion: 'SPDX-2.3', packages: [] } });
      }
      if (url.includes('/dependabot/alerts') && !url.includes('page=2')) {
        return Response.json([{ number: 1 }, { number: 2 }], {
          headers: { Link: '<https://api.github.com/repos/acme/app/dependabot/alerts?state=open&per_page=100&page=2>; rel="next"' },
        });
      }
      if (url.includes('/dependabot/alerts') && url.includes('page=2')) {
        return Response.json([{ number: 3 }]);
      }
      return Response.json([]);
    });

    const ghRes = await syncGitHubRepository(store, 'acme/app', { token: 'gh-tok', liveCveCheck: false, fetchFn });
    expect(ghRes.ok).toBe(true);
    expect(ghRes.repository?.defenderPosture.dependabotAlerts).toBe(3);

    const msdo = parseMsdoSarif(
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'Checkov', rules: [] } },
            results: [{ ruleId: 'CKV_AZURE_35', level: 'error', message: { text: 'Storage firewall not set' } }],
          },
        ],
      }),
    );
    expect(msdo.iacFindingsCount).toBe(1);

    const sarif = toSarifReport(
      {
        summary: {
          packages: 1,
          affected: 1,
          clean: 0,
          undetermined: 0,
          knownExploited: 1,
          pwnWatchLiveMatches: 0,
          publicExploit: 0,
          malicious: 0,
          bySeverity: { critical: 0, high: 1, medium: 0, low: 0, none: 0 },
        },
        items: [
          {
            input: 'nuget/System.Text.Json@8.0.4',
            purl: 'pkg:nuget/System.Text.Json@8.0.4',
            ecosystem: 'nuget',
            name: 'System.Text.Json',
            version: '8.0.4',
            scope: 'runtime',
            relationship: 'direct',
            status: 'affected',
            worstSeverity: 'high',
            seen: 'version',
            fixedVersion: '8.0.5',
            malicious: false,
            advisories: [
              {
                advisoryId: 'CVE-2024-43485',
                cveId: 'CVE-2024-43485',
                title: '.NET Denial of Service Vulnerability',
                severity: 'high',
                cvssScore: 7.5,
                epssScore: 0.14,
                cisaKev: true,
                msrcExploitability: 'Exploitation More Likely',
                msrcKbArticles: ['KB5044281'],
                ssvcDecision: 'Act',
                cveNowExposure: null,
                cveNowCritical: true,
                pwnWatchLive: false,
                pwnWatchSlugs: [],
                publicExploitCount: 1,
                nucleiTemplateCount: 0,
                fixedVersions: ['8.0.5'],
                matchedRange: '< 8.0.5',
                sources: ['msrc', 'osv'],
                consensusStatus: 'consensus',
                malicious: false,
              },
            ],
          },
        ],
        checkedDatabases: ['msrc', 'osv'],
        complete: true,
        kevAvailable: true,
        mode: 'live',
        evaluatedAt: new Date().toISOString(),
      },
      'manifest.spdx.json',
    ) as { runs: Array<{ automationDetails?: { id: string }; tool: { driver: { rules: Array<{ help?: { markdown: string }; properties?: { precision?: string } }> } } }> };

    expect(sarif.runs[0]?.automationDetails?.id).toBe('ironbark-sbom/manifest.spdx.json');
    expect(sarif.runs[0]?.tool.driver.rules[0]?.properties?.precision).toBe('high');
    expect(sarif.runs[0]?.tool.driver.rules[0]?.help?.markdown).toContain('KB5044281');
  });
});
