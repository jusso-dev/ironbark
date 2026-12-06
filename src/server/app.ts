import fs from 'node:fs';
import path from 'node:path';
import { Hono, type Context } from 'hono';
import { getConnectorStatuses, isValidConnectorId, runConnectorSync } from '../connectors/manager.js';
import {
  buildSentinelLogsPayload,
  buildSentinelStixBundle,
  buildSentinelWatchlistCsv,
  generateSentinelKqlQueries,
  pushToSentinel,
} from '../connectors/sentinel.js';
import { CveCacheMiss, IncompleteScan, correlateCve, evaluateStack, ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { InvalidInventory, parseMsdoSarif, parseSbomOrLockfile, parseStackTokens } from '../sbom/parsers.js';
import {
  ADVISORY_ID_RE,
  ALL_DATABASES,
  APP_VERSION,
  ConnectorSyncBodySchema,
  SbomIngestBodySchema,
  SentinelPushBodySchema,
  StackEvaluateBodySchema,
  normalizeRepoSlug,
} from '../types.js';
import { requireAccess, type HttpAccess, type HttpEnv } from './auth.js';
import { renderEscalationFeed } from './feeds.js';
import {
  formatAssetMarkdown,
  formatAssetsMarkdown,
  formatCveMarkdown,
  formatCvesMarkdown,
  formatGettingStartedMarkdown,
  formatGuideMarkdown,
  formatIncidentsMarkdown,
  formatIndexMarkdown,
  formatLlmsTxt,
  formatPackageMarkdown,
  formatPackagesMarkdown,
  formatRepositoriesMarkdown,
  formatRepositoryMarkdown,
  formatSearchMarkdown,
  formatSentinelKqlMarkdown,
  formatStackMarkdown,
} from './markdown.js';
import { IronbarkMcpServer, type JsonRpcRequest } from './mcp.js';
import { buildOpenApiSpec, buildToolDefinitions } from './openapi.js';
import { evaluateAssetStack, evaluateOrIngestStack, evaluateRepoStack, loadOverview } from './operations.js';
import { toSarifReport } from './sarif.js';

const MD_HEADERS = { 'Content-Type': 'text/markdown; charset=utf-8' };

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
};

function md(c: Context, text: string) {
  return c.text(text, 200, MD_HEADERS);
}

function wantsMarkdown(c: Context, rawParam?: string): boolean {
  if (rawParam?.endsWith('.md') || c.req.path.endsWith('.md')) return true;
  return (c.req.header('accept') ?? '').includes('text/markdown');
}

function stripMdSuffix(s: string): string {
  return s.endsWith('.md') ? s.slice(0, -3) : s;
}

function safeDecodeURIComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function queryLimit(c: Context): number | undefined {
  const raw = c.req.query('limit');
  return raw ? Number.parseInt(raw, 10) : undefined;
}

function resolveWebDir(): string | null {
  for (const dir of [
    path.resolve(process.cwd(), 'dist/web'),
    path.resolve(import.meta.dirname, '../../../dist/web'),
  ]) {
    if (fs.existsSync(path.join(dir, 'index.html'))) return dir;
  }
  return null;
}

export function createApp(store: IronbarkStore, opts: { fetchFn?: FetchLike; webDir?: string | null; access?: HttpAccess } = {}) {
  const app = new Hono<HttpEnv>();
  const mcp = new IronbarkMcpServer(store, { fetchFn: opts.fetchFn });
  const webDir = opts.webDir !== undefined ? (opts.webDir ? path.resolve(opts.webDir) : null) : resolveWebDir();

  // Register both /path and /path.md for routes with static final segments.
  const getWithMd = (routePath: string, handler: (c: Context<HttpEnv>) => Response | Promise<Response>) => {
    app.get(routePath, handler);
    app.get(`${routePath}.md`, handler);
  };

  app.use('*', async (c, next) => {
    await next();
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'no-referrer');
  });

  app.onError((err, c) => {
    if (err instanceof IncompleteScan) return c.json({ error: 'incomplete_scan', evaluation: err.evaluation }, 503);
    if (err instanceof InvalidInventory) return c.json({ error: 'invalid_inventory', message: err.message }, 400);
    if (err instanceof CveCacheMiss) return c.json({ error: 'cache_miss', message: err.message }, 404);
    const message = err instanceof Error ? err.message : 'Unexpected server error';
    return c.json({ error: 'internal_error', message }, 500);
  });

  app.get('/healthz', (c) => c.json({ ok: true, service: 'ironbark' }));
  app.use(
    '*',
    requireAccess(
      opts.access ?? {
        adminToken: process.env.IRONBARK_ADMIN_TOKEN ?? '',
        readToken: process.env.IRONBARK_READ_TOKEN,
        publicOrigin: process.env.IRONBARK_PUBLIC_ORIGIN,
      },
    ),
  );

  app.get('/llms.txt', (c) => c.text(formatLlmsTxt(), 200, { 'Content-Type': 'text/plain; charset=utf-8' }));
  app.get('/v1', (c) => md(c, formatGuideMarkdown()));

  getWithMd('/v1/guide', (c) => {
    const guide = formatGuideMarkdown();
    return wantsMarkdown(c) ? md(c, guide) : c.json({ guide, endpoints: buildOpenApiSpec().paths });
  });

  getWithMd('/v1/getting-started', (c) => {
    const markdown = formatGettingStartedMarkdown();
    if (wantsMarkdown(c)) return md(c, markdown);
    return c.json({
      title: 'Getting Started with Ironbark',
      markdown,
      steps: [
        { step: 1, title: 'Local or Docker Quickstart', command: 'pnpm install && pnpm run build && pnpm start' },
        { step: 2, title: 'Scan First SBOM', command: 'node ./bin/ironbark.mjs scan examples/sboms/contoso-dotnet8-ms-sbom.spdx.json --live --format sarif' },
        { step: 3, title: 'Sync Public Threat Feeds', command: 'node ./bin/ironbark.mjs sync pwnwatch && node ./bin/ironbark.mjs sync kev' },
        { step: 4, title: 'Configure GitHub, Defender & Azure DevOps Connectors', envExample: '.env.example' },
        { step: 5, title: 'Connect MCP Agents', httpEndpoint: '/mcp', stdioCommand: 'ironbark mcp' },
      ],
    });
  });

  app.get('/v1/openapi.json', (c) => c.json(buildOpenApiSpec()));
  app.get('/v1/tools', (c) => c.json(buildToolDefinitions()));

  // Dataset Overview
  getWithMd('/v1/index', (c) => {
    const o = loadOverview(store, { repos: 20, assets: 20, escalations: 15, incidents: 15 });
    if (wantsMarkdown(c)) return md(c, formatIndexMarkdown(o.stats, o.repos, o.assets, o.escalations, o.incidents));
    return c.json({
      ...o.stats,
      topRepositories: o.repos.slice(0, 6),
      topAssets: o.assets.slice(0, 6),
      escalations: o.escalations.slice(0, 8),
      liveIncidents: o.incidents.slice(0, 8),
      _meta: { synthetic_demo: o.stats.hasSyntheticDemo, databases: ALL_DATABASES.length },
    });
  });

  // Search
  getWithMd('/v1/search', (c) => {
    const q = c.req.query('q') ?? '';
    const hits = store.search(q, { entityType: c.req.query('type') ?? undefined, limit: queryLimit(c) ?? 25 });
    return wantsMarkdown(c) ? md(c, formatSearchMarkdown(q, hits)) : c.json({ query: q, count: hits.length, items: hits });
  });

  // Repositories
  getWithMd('/v1/repositories', (c) => {
    const items = store.listRepositories({
      platform: c.req.query('platform') ?? undefined,
      severity: c.req.query('severity') ?? undefined,
      q: c.req.query('q') ?? undefined,
    });
    return wantsMarkdown(c) ? md(c, formatRepositoriesMarkdown(items)) : c.json({ count: items.length, items });
  });

  app.get('/v1/repositories/:platform/:owner/:name/sarif', async (c) => {
    const repo = store.getRepositoryByParts(c.req.param('platform'), c.req.param('owner'), c.req.param('name'));
    if (!repo) return c.json({ error: 'not_found' }, 404);
    const evalRes = await evaluateRepoStack(store, repo, { fetchFn: opts.fetchFn });
    return c.json(toSarifReport(evalRes, `${repo.fullName}/sbom`));
  });

  getWithMd('/v1/repositories/:platform/:owner/:name/stack', async (c) => {
    const repo = store.getRepositoryByParts(c.req.param('platform')!, c.req.param('owner')!, c.req.param('name')!);
    if (!repo) return c.json({ error: 'not_found' }, 404);
    const evalRes = await evaluateRepoStack(store, repo, { live: c.req.query('live') === 'true', fetchFn: opts.fetchFn });
    return wantsMarkdown(c) ? md(c, formatStackMarkdown(evalRes)) : c.json(evalRes);
  });

  app.get('/v1/repositories/:platform/:owner/:name', async (c) => {
    const rawName = c.req.param('name');
    const repo = store.getRepositoryByParts(c.req.param('platform'), c.req.param('owner'), stripMdSuffix(rawName));
    if (!repo) return c.json({ error: 'not_found' }, 404);
    const evalRes = await evaluateRepoStack(store, repo, { fetchFn: opts.fetchFn });
    const assets = store.listRuntimeAssets({ linkedRepoId: repo.id });
    if (wantsMarkdown(c, rawName)) return md(c, formatRepositoryMarkdown(repo, evalRes, assets));
    return c.json({ repository: repo, sboms: store.listSboms({ repoId: repo.id }), assets, evaluation: evalRes });
  });

  app.delete('/v1/repositories/:platform/:owner/:name', (c) => {
    const repo = store.getRepositoryByParts(c.req.param('platform'), c.req.param('owner'), c.req.param('name'));
    if (!repo) return c.json({ error: 'not_found' }, 404);
    store.deleteRepository(repo.id);
    return c.json({ deleted: true, id: repo.id });
  });

  // CVEs
  getWithMd('/v1/cves', (c) => {
    const items = store.listCves({
      severity: c.req.query('severity') ?? undefined,
      kevOnly: c.req.query('kev') === 'true',
      msrcOnly: c.req.query('msrc') === 'true',
      pwnWatchOnly: c.req.query('pwnwatch') === 'true',
      cveNowCriticalOnly: c.req.query('cvenow_critical') === 'true',
      consensus: c.req.query('consensus') ?? undefined,
      q: c.req.query('q') ?? undefined,
      limit: queryLimit(c) ?? 100,
    });
    return wantsMarkdown(c) ? md(c, formatCvesMarkdown(items)) : c.json({ count: items.length, items });
  });

  app.get('/v1/cves/:cveId', async (c) => {
    const rawId = c.req.param('cveId');
    const cveId = stripMdSuffix(rawId).trim();
    if (!ADVISORY_ID_RE.test(cveId)) {
      return c.json(
        { error: 'invalid_advisory_id', detail: 'Expected a valid CVE, GHSA, GO, PYSEC, RUSTSEC, or MAL identifier' },
        400,
      );
    }
    const live =
      c.req.query('live') === 'true' ||
      (c.req.query('live') === undefined && c.get('role') === 'admin' && !store.getCve(cveId));
    const res = await correlateCve(store, cveId, { live, fetchFn: opts.fetchFn });
    return wantsMarkdown(c, rawId) ? md(c, formatCveMarkdown(res.cve, res.blastRadius)) : c.json({ cve: res.cve, blastRadius: res.blastRadius });
  });

  // Live Incidents (pwn.watch, cve.now & Sentinel)
  getWithMd('/v1/incidents', (c) => {
    const items = store.listIncidents({
      source: c.req.query('source') ?? undefined,
      category: c.req.query('category') ?? undefined,
      status: c.req.query('status') ?? undefined,
      tag: c.req.query('tag') ?? undefined,
      inEstate: c.req.query('in_estate') === 'true',
    });
    return wantsMarkdown(c) ? md(c, formatIncidentsMarkdown(items)) : c.json({ count: items.length, items });
  });

  app.get('/v1/incidents/:id', (c) => {
    const raw = c.req.param('id');
    const inc = store.getIncident(stripMdSuffix(raw));
    if (!inc) return c.json({ error: 'not_found' }, 404);
    return wantsMarkdown(c, raw) ? md(c, formatIncidentsMarkdown([inc])) : c.json({ incident: inc });
  });

  // Packages (supports scoped npm @scope/pkg and Go golang.org/x/net via wildcard tail)
  getWithMd('/v1/packages', (c) => {
    const items = store.listPackages({
      ecosystem: c.req.query('ecosystem') ?? undefined,
      status: c.req.query('status') ?? undefined,
      q: c.req.query('q') ?? undefined,
    });
    return wantsMarkdown(c) ? md(c, formatPackagesMarkdown(items)) : c.json({ count: items.length, items });
  });

  app.get('/v1/packages/:ecosystem/*', (c) => {
    const ecosystem = c.req.param('ecosystem');
    const prefix = `/v1/packages/${ecosystem}/`;
    const idx = c.req.path.indexOf(prefix);
    const rawTail = safeDecodeURIComponent(idx >= 0 ? c.req.path.slice(idx + prefix.length) : '');
    if (rawTail === null) return c.json({ error: 'invalid_encoding' }, 400);
    const pkgName = stripMdSuffix(rawTail);
    if (!pkgName) return c.json({ error: 'not_found' }, 404);
    const detail = store.getPackageDetail(ecosystem, pkgName);
    return wantsMarkdown(c, rawTail) ? md(c, formatPackageMarkdown(detail)) : c.json(detail);
  });

  // Defender Runtime Assets
  getWithMd('/v1/assets', (c) => {
    const items = store.listRuntimeAssets({
      source: c.req.query('source') ?? undefined,
      exposure: c.req.query('exposure') ?? undefined,
    });
    return wantsMarkdown(c) ? md(c, formatAssetsMarkdown(items)) : c.json({ count: items.length, items });
  });

  app.get('/v1/assets/:id', async (c) => {
    const rawId = safeDecodeURIComponent(c.req.param('id'));
    if (rawId === null) return c.json({ error: 'invalid_encoding' }, 400);
    const asset = store.getRuntimeAsset(stripMdSuffix(rawId));
    if (!asset) return c.json({ error: 'not_found' }, 404);
    const evaluation = await evaluateAssetStack(store, asset, { fetchFn: opts.fetchFn });
    if (wantsMarkdown(c, rawId)) return md(c, formatAssetMarkdown(asset, evaluation));
    return c.json({ asset, linkedRepo: asset.linkedRepoId ? store.getRepository(asset.linkedRepoId) : null, evaluation });
  });

  // Stack Evaluation (GET & POST)
  getWithMd('/v1/stack', async (c) => {
    const tokens = (c.req.query('p') ?? '').split(',').map((t) => t.trim()).filter(Boolean);
    const comps = parseStackTokens(tokens, { dedupe: false });
    const evalRes = await evaluateStack(store, comps, { live: c.req.query('live') === 'true', fetchFn: opts.fetchFn });
    const format = (c.req.query('format') ?? (wantsMarkdown(c) ? 'md' : 'json')).toLowerCase();
    if (format === 'sarif') return c.json(toSarifReport(evalRes));
    if (format === 'md' || wantsMarkdown(c)) return md(c, formatStackMarkdown(evalRes));
    return c.json(evalRes);
  });

  app.post('/v1/stack', async (c) => {
    const parsedBody = StackEvaluateBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsedBody.success) return c.json({ error: 'invalid_request', details: parsedBody.error.flatten() }, 400);
    const body = parsedBody.data;
    if (c.get('role') === 'read' && (body.ingest || body.live)) return c.json({ error: 'admin_required' }, 403);

    const res = await evaluateOrIngestStack(store, body, { fetchFn: opts.fetchFn });
    if (res.kind === 'ingested') return c.json({ ...res.evaluation, sbom: res.sbom, repository: res.repository });

    const format = c.req.query('format')?.toLowerCase();
    if (format === 'sarif') return c.json(toSarifReport(res.evaluation, body.filename ?? 'sbom-manifest.json'));
    if (format === 'md') return md(c, formatStackMarkdown(res.evaluation));
    return c.json({ ...res.evaluation, format: res.format, warnings: res.warnings });
  });

  // SBOMs List, Ingest, and SARIF
  app.get('/v1/sboms', (c) => {
    const items = store.listSboms({
      repoId: c.req.query('repoId') ?? undefined,
      assetId: c.req.query('assetId') ?? undefined,
    });
    return c.json({ count: items.length, items });
  });

  app.post('/v1/sboms', async (c) => {
    const parsedBody = SbomIngestBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsedBody.success) return c.json({ error: 'invalid_request', details: parsedBody.error.flatten() }, 400);
    const { content, filename, live, repository, platform } = parsedBody.data;

    if (filename.toLowerCase().endsWith('.sarif') || (content.includes('"$schema"') && content.includes('"runs"'))) {
      try {
        const sarifSummary = parseMsdoSarif(content);
        if (repository) {
          const clean = repository.replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '');
          const slug = normalizeRepoSlug(clean, platform);
          const existing = store.getRepositoryByParts(platform, slug.owner, slug.name);
          if (existing) {
            store.upsertRepository({
              ...existing,
              defenderPosture: {
                ...existing.defenderPosture,
                msdoEnabled: true,
                iacMisconfigurations: Math.max(existing.defenderPosture.iacMisconfigurations, sarifSummary.iacFindingsCount),
                secretScanningAlerts: Math.max(existing.defenderPosture.secretScanningAlerts, sarifSummary.secretFindingsCount),
                sarifTools: sarifSummary.tools,
              },
            });
          }
        }
        return c.json({ type: 'sarif-summary', summary: sarifSummary }, 201);
      } catch {
        // Fall through to SBOM parser
      }
    }

    const parsed = parseSbomOrLockfile(content, filename);
    const res = await ingestSbomIntoEstate(store, parsed, { repository, platform, live, fetchFn: opts.fetchFn });
    return c.json(res, 201);
  });

  app.delete('/v1/sboms/:id', (c) => {
    const id = c.req.param('id');
    if (!store.deleteSbom(id)) return c.json({ error: 'not_found' }, 404);
    return c.json({ deleted: true, id });
  });

  app.get('/v1/sboms/:id/sarif', async (c) => {
    const sbom = store.getSbom(c.req.param('id'));
    if (!sbom) return c.json({ error: 'not_found' }, 404);
    const evalRes = await evaluateStack(store, store.getSbomComponents(sbom.id), { live: false, fetchFn: opts.fetchFn });
    return c.json(toSarifReport(evalRes, sbom.documentName ?? sbom.id));
  });

  // Connectors
  app.get('/v1/connectors', (c) => {
    const items = getConnectorStatuses(store);
    return c.json({ count: items.length, items });
  });

  app.post('/v1/connectors/:id/sync', async (c) => {
    const id = c.req.param('id');
    if (!isValidConnectorId(id)) return c.json({ error: 'unknown_connector', detail: `Unknown connector: ${id}` }, 404);
    const parsedBody = ConnectorSyncBodySchema.safeParse((await c.req.json().catch(() => ({}))) ?? {});
    if (!parsedBody.success) return c.json({ error: 'invalid_request', details: parsedBody.error.flatten() }, 400);
    const res = await runConnectorSync(store, id, { ...parsedBody.data, fetchFn: opts.fetchFn });
    return c.json(res, res.ok || res.status === 'not_configured' ? 200 : 502);
  });

  // Microsoft Sentinel Exports & Live Push
  getWithMd('/v1/sentinel/watchlist', (c) => {
    const wl = buildSentinelWatchlistCsv(store);
    if ((c.req.query('format') ?? '').toLowerCase() === 'json') {
      return c.json({ itemsSearchKey: wl.itemsSearchKey, rowCount: wl.rowCount, csv: wl.csv });
    }
    if (wantsMarkdown(c)) {
      return md(c, `# Microsoft Sentinel Watchlist CSV\n\n- **Search Key**: \`${wl.itemsSearchKey}\`\n- **Rows**: ${wl.rowCount}\n\n\`\`\`csv\n${wl.csv}\`\`\`\n`);
    }
    return c.text(wl.csv, 200, { 'Content-Type': 'text/csv; charset=utf-8' });
  });

  app.get('/v1/sentinel/stix', (c) => c.json(buildSentinelStixBundle(store)));

  app.get('/v1/sentinel/logs', (c) => {
    const records = buildSentinelLogsPayload(store);
    return c.json({ stream: 'Custom-IronbarkFindings_CL', count: records.length, records });
  });

  getWithMd('/v1/sentinel/kql', (c) => {
    const queries = generateSentinelKqlQueries(store, {
      watchlistAlias: c.req.query('watchlist') ?? undefined,
      tableName: c.req.query('table') ?? undefined,
    });
    return wantsMarkdown(c) ? md(c, formatSentinelKqlMarkdown(queries)) : c.json({ count: queries.length, queries });
  });

  app.post('/v1/sentinel/push', async (c) => {
    const parsedBody = SentinelPushBodySchema.safeParse((await c.req.json().catch(() => ({}))) ?? {});
    if (!parsedBody.success) return c.json({ error: 'invalid_request', details: parsedBody.error.flatten() }, 400);
    const res = await pushToSentinel(store, { ...parsedBody.data, fetchFn: opts.fetchFn });
    return c.json(res, res.ok ? 200 : 502);
  });

  // Escalation Feeds
  app.get('/v1/feed', (c) => {
    const formatParam = (c.req.query('format') ?? 'rss').toLowerCase();
    const format = formatParam === 'atom' || formatParam === 'json' ? formatParam : 'rss';
    const events = store.listEscalations({
      scope: c.req.query('scope') === 'estate' ? 'estate' : 'all',
      severity: c.req.query('severity') ?? undefined,
      kind: c.req.query('kind') ?? undefined,
      limit: queryLimit(c) ?? 50,
    });
    const url = new URL(c.req.url);
    const rendered = renderEscalationFeed(events, format, `${url.protocol}//${url.host}`);
    return c.text(rendered.body, 200, { 'Content-Type': rendered.contentType });
  });

  // MCP Streamable HTTP Endpoint (supports single & JSON-RPC batch requests)
  app.post('/mcp', async (c) => {
    const payload = await c.req.json().catch(() => null);
    if (!payload || typeof payload !== 'object') {
      return c.json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400);
    }
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return c.json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: empty batch' } }, 400);
      }
      const results = (await Promise.all(payload.map((item) => mcp.handleRequest(item as JsonRpcRequest, c.get('role'))))).filter(
        (r): r is Record<string, unknown> => r !== null,
      );
      return results.length === 0 ? c.body(null, 202) : c.json(results);
    }
    const resp = await mcp.handleRequest(payload as JsonRpcRequest, c.get('role'));
    return resp === null ? c.body(null, 202) : c.json(resp);
  });

  app.get('/mcp', (c) =>
    c.json({
      name: 'ironbark',
      version: APP_VERSION,
      transport: 'streamable-http',
      protocolVersion: '2025-03-26',
      tools: buildToolDefinitions().tools.map((t) => t.name),
    }),
  );

  // Serve compiled SPA from dist/web
  app.get('*', (c) => {
    if (c.req.path.startsWith('/v1/') || c.req.path === '/v1' || c.req.path === '/mcp') {
      return c.json({ error: 'not_found' }, 404);
    }
    if (!webDir) {
      return c.html(
        '<!doctype html><html><body><h1>Ironbark API Running</h1><p>Build web UI with <code>pnpm run build:web</code>.</p></body></html>',
        200,
      );
    }
    const decodedPath = safeDecodeURIComponent(c.req.path);
    if (decodedPath === null) return c.json({ error: 'invalid_encoding' }, 400);
    const reqRel = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const resolved = path.resolve(webDir, reqRel);
    const isInsideWebDir = resolved === webDir || resolved.startsWith(`${webDir}${path.sep}`);
    if (isInsideWebDir && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      const ext = path.extname(resolved);
      return c.body(fs.readFileSync(resolved), 200, {
        'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
        'Cache-Control': reqRel.startsWith('assets/') ? 'public, max-age=31536000, immutable' : 'no-cache',
      });
    }
    return c.html(fs.readFileSync(path.join(webDir, 'index.html'), 'utf8'), 200, { 'Cache-Control': 'no-cache' });
  });

  return app;
}
