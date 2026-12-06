import readline from 'node:readline';
import { isValidConnectorId, runConnectorSync } from '../connectors/manager.js';
import {
  buildSentinelLogsPayload,
  buildSentinelStixBundle,
  buildSentinelWatchlistCsv,
  generateSentinelKqlQueries,
  pushToSentinel,
} from '../connectors/sentinel.js';
import { correlateCve, evaluateStack, ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { parseSbomOrLockfile } from '../sbom/parsers.js';
import { parseStackToken } from '../sbom/purl.js';
import { ADVISORY_ID_RE, type NormalizedComponent } from '../types.js';
import {
  formatAssetMarkdown,
  formatCveMarkdown,
  formatGettingStartedMarkdown,
  formatGuideMarkdown,
  formatIncidentsMarkdown,
  formatIndexMarkdown,
  formatPackageMarkdown,
  formatRepositoryMarkdown,
  formatStackMarkdown,
} from './markdown.js';
import { buildToolDefinitions } from './openapi.js';

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: unknown;
  params?: Record<string, unknown>;
}

const MCP_RESOURCES = [
  {
    uri: 'ironbark://index',
    name: 'Estate Overview',
    description: 'Markdown summary of ingested repositories, Defender assets, CVEs, and live incidents.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'ironbark://guide',
    name: 'Ironbark API & Intelligence Guide',
    description: 'Reference for the 10 correlated vulnerability databases and REST/MCP endpoints.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'ironbark://getting-started',
    name: 'Getting Started Guide',
    description: 'Quickstart for SBOM scanning, live threat feeds, Defender/GitHub connectors, and MCP.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'ironbark://incidents',
    name: 'Live Security Incidents',
    description: 'Active pwn.watch, cve.now, and Microsoft Sentinel incidents correlated against the estate.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'ironbark://sentinel',
    name: 'Microsoft Sentinel KQL & Watchlist Pack',
    description: 'Estate-scoped KQL hunting queries and Watchlist summary for Microsoft Sentinel.',
    mimeType: 'text/markdown',
  },
] as const;

export class IronbarkMcpServer {
  private readonly fetchFn?: FetchLike;

  constructor(private readonly store: IronbarkStore, opts: { fetchFn?: FetchLike } = {}) {
    this.fetchFn = opts.fetchFn;
  }

  async handleRequest(req: JsonRpcRequest, role: 'read' | 'admin' = 'admin'): Promise<Record<string, unknown> | null> {
    if (!req || typeof req !== 'object' || typeof req.method !== 'string' || !req.method.trim()) {
      return {
        jsonrpc: '2.0',
        id: req && typeof req === 'object' ? (req.id ?? null) : null,
        error: { code: -32600, message: 'Invalid Request: method must be a non-empty string' },
      };
    }

    const id = req.id ?? null;

    if (req.method === 'notifications/initialized' || req.method === 'notifications/cancelled') {
      return null;
    }

    if (req.method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: {
            tools: { listChanged: false },
            resources: { listChanged: false },
          },
          serverInfo: { name: 'ironbark', version: '0.1.0' },
        },
      };
    }

    if (req.method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }

    if (req.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: buildToolDefinitions(),
      };
    }

    if (req.method === 'resources/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: { resources: MCP_RESOURCES },
      };
    }

    if (req.method === 'resources/read') {
      const uri = typeof req.params?.uri === 'string' ? req.params.uri.trim() : '';
      if (!uri) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: 'Invalid params: uri is required' },
        };
      }
      const text = this.readResource(uri);
      if (text === null) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32002, message: `Resource not found: ${uri}` },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          contents: [{ uri, mimeType: 'text/markdown', text }],
        },
      };
    }

    if (req.method === 'tools/call') {
      const params = req.params ?? {};
      const toolName = typeof params.name === 'string' ? params.name.trim() : '';
      if (!toolName) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: 'Invalid params: tool name is required' },
        };
      }
      const args = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<string, unknown>;

      try {
        if (role === 'read') {
          const readTools = ['get_security_context', 'search_security_context', 'correlate_cve',
            'analyze_sbom', 'list_live_incidents', 'estate_blast_radius', 'sentinel_export'];
          if (!readTools.includes(toolName) || args.ingest || args.live || args.push) throw new Error('Administrator access required');
        }
        const text = await this.executeTool(toolName, role === 'read' ? { ...args, live: false } : args);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            isError: true,
            content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
          },
        };
      }
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    };
  }

  private readResource(uri: string): string | null {
    if (uri === 'ironbark://index') {
      return formatIndexMarkdown(
        this.store.getIndexStats(),
        this.store.listRepositories({ limit: 10 }),
        this.store.listRuntimeAssets({ limit: 10 }),
        this.store.listEscalations({ limit: 10 }),
        this.store.listIncidents({ status: 'live', limit: 10 }),
      );
    }
    if (uri === 'ironbark://guide') {
      return formatGuideMarkdown();
    }
    if (uri === 'ironbark://getting-started') {
      return formatGettingStartedMarkdown();
    }
    if (uri === 'ironbark://incidents') {
      return formatIncidentsMarkdown(this.store.listIncidents({ limit: 50 }));
    }
    if (uri === 'ironbark://sentinel') {
      const queries = generateSentinelKqlQueries(this.store);
      return [
        '# Microsoft Sentinel KQL Queries (Ironbark)',
        '',
        ...queries.flatMap((q) => [`## ${q.name}`, '', `**Tactic**: ${q.tactic} — ${q.description}`, '', '```kql', q.kql, '```', '']),
      ].join('\n');
    }
    return null;
  }

  private async executeTool(name: string, args: Record<string, unknown>): Promise<string> {
    switch (name) {
      case 'get_security_context': {
        const type = String(args.type ?? 'dataset');
        const id = typeof args.id === 'string' ? args.id.trim() : '';
        const live = Boolean(args.live);
        if (type === 'dataset') {
          return formatIndexMarkdown(
            this.store.getIndexStats(),
            this.store.listRepositories({ limit: 10 }),
            this.store.listRuntimeAssets({ limit: 10 }),
            this.store.listEscalations({ limit: 10 }),
            this.store.listIncidents({ status: 'live', limit: 10 }),
          );
        }
        if (!id) throw new Error(`Missing required parameter "id" for type "${type}"`);
        if (type === 'cve') {
          if (!ADVISORY_ID_RE.test(id)) throw new Error(`Invalid CVE or advisory ID: ${id}`);
          const res = await correlateCve(this.store, id, { live, fetchFn: this.fetchFn });
          return formatCveMarkdown(res.cve, res.blastRadius);
        }
        if (type === 'repository') {
          const repo = this.store.getRepository(id) ?? this.store.listRepositories({ q: id, limit: 1 })[0];
          if (!repo) throw new Error(`Repository not found: ${id}`);
          const comps = repo.latestSbomId ? this.store.getSbomComponents(repo.latestSbomId) : [];
          const evalRes = await evaluateStack(this.store, comps, { live: false, fetchFn: this.fetchFn });
          return formatRepositoryMarkdown(repo, evalRes, this.store.listRuntimeAssets({ linkedRepoId: repo.id }));
        }
        if (type === 'package') {
          const [eco, ...rest] = id.split('/');
          if (!eco || rest.length === 0) throw new Error('Expected package as ecosystem/name');
          return formatPackageMarkdown(this.store.getPackageDetail(eco, rest.join('/')));
        }
        if (type === 'asset') {
          const asset = this.store.getRuntimeAsset(id) ?? this.store.listRuntimeAssets().find((a) => a.name === id);
          if (!asset) throw new Error(`Asset not found: ${id}`);
          const sbom = this.store.listSboms({ assetId: asset.id, limit: 1 })[0];
          const comps = sbom ? this.store.getSbomComponents(sbom.id) : [];
          return formatAssetMarkdown(asset, await evaluateStack(this.store, comps, { live: false, fetchFn: this.fetchFn }));
        }
        if (type === 'incident') {
          const inc = this.store.getIncident(id);
          if (!inc) throw new Error(`Incident not found: ${id}`);
          return JSON.stringify(inc, null, 2);
        }
        throw new Error(`Unsupported type: ${type}`);
      }

      case 'search_security_context': {
        const q = typeof args.query === 'string' ? args.query.trim() : '';
        if (!q) throw new Error('Missing required parameter: query');
        const entityType = typeof args.entity_type === 'string' ? args.entity_type : undefined;
        const limit = typeof args.limit === 'number' ? args.limit : 20;
        const hits = this.store.search(q, { entityType, limit });
        return JSON.stringify({ query: q, count: hits.length, hits }, null, 2);
      }

      case 'correlate_cve': {
        const cveId = typeof args.cve_id === 'string' ? args.cve_id.trim() : '';
        if (!cveId || !ADVISORY_ID_RE.test(cveId)) {
          throw new Error(`Invalid or missing cve_id: ${cveId || '(empty)'}`);
        }
        const live = args.live !== false;
        const res = await correlateCve(this.store, cveId, { live, fetchFn: this.fetchFn });
        return formatCveMarkdown(res.cve, res.blastRadius);
      }

      case 'analyze_sbom': {
        const live = args.live !== false;
        const ingest = Boolean(args.ingest);
        let components: NormalizedComponent[] = [];
        let parsed = null;
        if (typeof args.content === 'string' && args.content.trim()) {
          parsed = parseSbomOrLockfile(args.content, typeof args.filename === 'string' ? args.filename : '');
          components = parsed.components;
        } else if (Array.isArray(args.packages)) {
          for (const raw of args.packages) {
            const p = parseStackToken(String(raw));
            if (!p) throw new Error('Unrecognized package token');
            components.push({
              purl: p.purl,
              cpe: p.qualifiers.cpe,
              ecosystem: p.ecosystem,
              namespace: p.namespace,
              name: p.name,
              canonicalName: p.canonicalName,
              version: p.version,
              scope: 'runtime',
              relationship: 'direct',
            });
          }
        }
        if (ingest && parsed) {
          const res = await ingestSbomIntoEstate(this.store, parsed, {
            repository: typeof args.repository === 'string' ? args.repository : undefined,
            live,
            fetchFn: this.fetchFn,
          });
          return formatStackMarkdown(res.evaluation);
        }
        return formatStackMarkdown(await evaluateStack(this.store, components, { live, fetchFn: this.fetchFn }));
      }

      case 'list_live_incidents': {
        const list = this.store.listIncidents({
          source: typeof args.source === 'string' ? args.source : undefined,
          tag: typeof args.tag === 'string' ? args.tag : undefined,
          inEstate: typeof args.in_estate === 'boolean' ? args.in_estate : undefined,
        });
        return formatIncidentsMarkdown(list);
      }

      case 'estate_blast_radius': {
        if (typeof args.cve_id === 'string' && args.cve_id.trim()) {
          return JSON.stringify(this.store.getEstateBlastRadius(args.cve_id.trim()), null, 2);
        }
        if (typeof args.package === 'string' && args.package.trim()) {
          const [eco, ...rest] = args.package.trim().split('/');
          if (!eco || rest.length === 0) throw new Error('Expected package as ecosystem/name');
          return JSON.stringify(this.store.getPackageDetail(eco, rest.join('/')), null, 2);
        }
        throw new Error('Provide cve_id or package');
      }

      case 'sync_connector': {
        const connector = typeof args.connector === 'string' ? args.connector.trim() : '';
        if (!isValidConnectorId(connector)) {
          throw new Error(`Unknown connector: ${connector || '(empty)'}`);
        }
        const res = await runConnectorSync(this.store, connector, {
          target: typeof args.target === 'string' ? args.target : undefined,
          org: typeof args.org === 'string' ? args.org : undefined,
          fetchFn: this.fetchFn,
        });
        return JSON.stringify(res, null, 2);
      }

      case 'sentinel_export': {
        if (Boolean(args.push)) {
          const rawTarget = typeof args.target === 'string' ? args.target : 'all';
          const target = rawTarget === 'logs' || rawTarget === 'watchlist' || rawTarget === 'ti' ? rawTarget : 'all';
          const res = await pushToSentinel(this.store, {
            target,
            watchlistAlias: typeof args.watchlist_alias === 'string' ? args.watchlist_alias : undefined,
            fetchFn: this.fetchFn,
          });
          return JSON.stringify(res, null, 2);
        }
        const artifact = typeof args.artifact === 'string' ? args.artifact : 'kql';
        if (artifact === 'watchlist') {
          return buildSentinelWatchlistCsv(this.store).csv;
        }
        if (artifact === 'stix') {
          return JSON.stringify(buildSentinelStixBundle(this.store), null, 2);
        }
        if (artifact === 'logs') {
          return JSON.stringify(buildSentinelLogsPayload(this.store), null, 2);
        }
        const queries = generateSentinelKqlQueries(this.store, {
          watchlistAlias: typeof args.watchlist_alias === 'string' ? args.watchlist_alias : undefined,
        });
        return [
          '# Microsoft Sentinel KQL Queries',
          '',
          ...queries.flatMap((q) => [`## ${q.name}`, '', q.description, '', '```kql', q.kql, '```', '']),
        ].join('\n');
      }

      default:
        throw new Error(`Unknown MCP tool: ${name}`);
    }
  }
}

export function startStdioMcpServer(store: IronbarkStore): void {
  const mcp = new IronbarkMcpServer(store);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    void (async () => {
      try {
        const parsed = JSON.parse(trimmed) as JsonRpcRequest;
        const response = await mcp.handleRequest(parsed);
        if (response !== null) {
          process.stdout.write(`${JSON.stringify(response)}\n`);
        }
      } catch (err) {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
          })}\n`,
        );
      }
    })();
  });
}
