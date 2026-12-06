import readline from 'node:readline';
import { isValidConnectorId, runConnectorSync } from '../connectors/manager.js';
import { generateSentinelKqlQueries, pushToSentinel } from '../connectors/sentinel.js';
import { correlateCve } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { ADVISORY_ID_RE, APP_VERSION } from '../types.js';
import {
  formatAssetMarkdown,
  formatCveMarkdown,
  formatGettingStartedMarkdown,
  formatGuideMarkdown,
  formatIncidentsMarkdown,
  formatIndexMarkdown,
  formatPackageMarkdown,
  formatRepositoryMarkdown,
  formatSentinelKqlMarkdown,
  formatStackMarkdown,
} from './markdown.js';
import { MCP_TOOLS_BY_NAME, buildToolDefinitions } from './openapi.js';
import {
  evaluateAssetStack,
  evaluateOrIngestStack,
  evaluateRepoStack,
  exportSentinelArtifact,
  loadOverview,
  normalizeSentinelPushTarget,
  parsePackageRef,
} from './operations.js';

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

function rpcOk(id: string | number | null, result: unknown): Record<string, unknown> {
  return { jsonrpc: '2.0', id, result };
}

function rpcErr(id: string | number | null, code: number, message: string): Record<string, unknown> {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

export class IronbarkMcpServer {
  private readonly fetchFn?: FetchLike;

  constructor(private readonly store: IronbarkStore, opts: { fetchFn?: FetchLike } = {}) {
    this.fetchFn = opts.fetchFn;
  }

  async handleRequest(req: JsonRpcRequest, role: 'read' | 'admin' = 'admin'): Promise<Record<string, unknown> | null> {
    if (!req || typeof req !== 'object' || typeof req.method !== 'string' || !req.method.trim()) {
      return rpcErr(req && typeof req === 'object' ? (req.id ?? null) : null, -32600, 'Invalid Request: method must be a non-empty string');
    }

    const id = req.id ?? null;

    switch (req.method) {
      case 'notifications/initialized':
      case 'notifications/cancelled':
        return null;

      case 'initialize':
        return rpcOk(id, {
          protocolVersion: '2025-03-26',
          capabilities: { tools: { listChanged: false }, resources: { listChanged: false } },
          serverInfo: { name: 'ironbark', version: APP_VERSION },
        });

      case 'ping':
        return rpcOk(id, {});

      case 'tools/list':
        return rpcOk(id, buildToolDefinitions());

      case 'resources/list':
        return rpcOk(id, { resources: MCP_RESOURCES });

      case 'resources/read': {
        const uri = typeof req.params?.uri === 'string' ? req.params.uri.trim() : '';
        if (!uri) return rpcErr(id, -32602, 'Invalid params: uri is required');
        const text = this.readResource(uri);
        if (text === null) return rpcErr(id, -32002, `Resource not found: ${uri}`);
        return rpcOk(id, { contents: [{ uri, mimeType: 'text/markdown', text }] });
      }

      case 'tools/call': {
        const params = req.params ?? {};
        const toolName = typeof params.name === 'string' ? params.name.trim() : '';
        if (!toolName) return rpcErr(id, -32602, 'Invalid params: tool name is required');
        const rawArgs = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<string, unknown>;

        try {
          const tool = MCP_TOOLS_BY_NAME.get(toolName);
          if (role === 'read' && (!tool?.readAllowed || rawArgs.ingest || rawArgs.live || rawArgs.push)) {
            throw new Error('Administrator access required');
          }
          if (!tool) throw new Error(`Unknown MCP tool: ${toolName}`);

          const effectiveInput = role === 'read' ? { ...rawArgs, live: false } : rawArgs;
          const parsed = tool.schema.safeParse(effectiveInput);
          if (!parsed.success) {
            throw new Error(parsed.error.issues.map((i) => `${i.path.join('.') || 'arguments'}: ${i.message}`).join('; '));
          }
          const validated = parsed.data as Record<string, unknown>;
          if (role === 'read' && (validated.live || validated.ingest || validated.push)) {
            throw new Error('Administrator access required');
          }

          const text = await this.executeTool(toolName, validated);
          return rpcOk(id, { content: [{ type: 'text', text }] });
        } catch (err) {
          return rpcOk(id, {
            isError: true,
            content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
          });
        }
      }

      default:
        return rpcErr(id, -32601, `Method not found: ${req.method}`);
    }
  }

  private readResource(uri: string): string | null {
    switch (uri) {
      case 'ironbark://index': {
        const o = loadOverview(this.store);
        return formatIndexMarkdown(o.stats, o.repos, o.assets, o.escalations, o.incidents);
      }
      case 'ironbark://guide':
        return formatGuideMarkdown();
      case 'ironbark://getting-started':
        return formatGettingStartedMarkdown();
      case 'ironbark://incidents':
        return formatIncidentsMarkdown(this.store.listIncidents({ limit: 50 }));
      case 'ironbark://sentinel':
        return formatSentinelKqlMarkdown(generateSentinelKqlQueries(this.store));
      default:
        return null;
    }
  }

  private async executeTool(name: string, args: Record<string, unknown>): Promise<string> {
    switch (name) {
      case 'get_security_context': {
        const type = String(args.type ?? 'dataset');
        const id = typeof args.id === 'string' ? args.id.trim() : '';
        if (type === 'dataset') {
          const o = loadOverview(this.store);
          return formatIndexMarkdown(o.stats, o.repos, o.assets, o.escalations, o.incidents);
        }
        if (!id) throw new Error(`Missing required parameter "id" for type "${type}"`);
        if (type === 'cve') {
          if (!ADVISORY_ID_RE.test(id)) throw new Error(`Invalid CVE or advisory ID: ${id}`);
          const res = await correlateCve(this.store, id, { live: Boolean(args.live), fetchFn: this.fetchFn });
          return formatCveMarkdown(res.cve, res.blastRadius);
        }
        if (type === 'repository') {
          const repo = this.store.getRepository(id) ?? this.store.listRepositories({ q: id, limit: 1 })[0];
          if (!repo) throw new Error(`Repository not found: ${id}`);
          const evalRes = await evaluateRepoStack(this.store, repo, { fetchFn: this.fetchFn });
          return formatRepositoryMarkdown(repo, evalRes, this.store.listRuntimeAssets({ linkedRepoId: repo.id }));
        }
        if (type === 'package') {
          const { ecosystem, name: pkgName } = parsePackageRef(id);
          return formatPackageMarkdown(this.store.getPackageDetail(ecosystem, pkgName));
        }
        if (type === 'asset') {
          const asset = this.store.getRuntimeAsset(id) ?? this.store.listRuntimeAssets().find((a) => a.name === id);
          if (!asset) throw new Error(`Asset not found: ${id}`);
          return formatAssetMarkdown(asset, await evaluateAssetStack(this.store, asset, { fetchFn: this.fetchFn }));
        }
        if (type === 'incident') {
          const inc = this.store.getIncident(id);
          if (!inc) throw new Error(`Incident not found: ${id}`);
          return JSON.stringify(inc, null, 2);
        }
        throw new Error(`Unsupported type: ${type}`);
      }

      case 'search_security_context': {
        const q = String(args.query).trim();
        const hits = this.store.search(q, {
          entityType: args.entity_type as string | undefined,
          limit: (args.limit as number | undefined) ?? 20,
        });
        return JSON.stringify({ query: q, count: hits.length, hits }, null, 2);
      }

      case 'correlate_cve': {
        const cveId = String(args.cve_id).trim();
        if (!ADVISORY_ID_RE.test(cveId)) throw new Error(`Invalid or missing cve_id: ${cveId || '(empty)'}`);
        const res = await correlateCve(this.store, cveId, { live: Boolean(args.live), fetchFn: this.fetchFn });
        return formatCveMarkdown(res.cve, res.blastRadius);
      }

      case 'analyze_sbom': {
        const res = await evaluateOrIngestStack(
          this.store,
          {
            content: args.content as string | undefined,
            packages: args.packages as string[] | undefined,
            filename: args.filename as string | undefined,
            repository: args.repository as string | undefined,
            ingest: Boolean(args.ingest),
            live: Boolean(args.live),
          },
          { fetchFn: this.fetchFn },
        );
        return formatStackMarkdown(res.evaluation);
      }

      case 'list_live_incidents': {
        const list = this.store.listIncidents({
          source: args.source as string | undefined,
          tag: args.tag as string | undefined,
          inEstate: args.in_estate as boolean | undefined,
        });
        return formatIncidentsMarkdown(list);
      }

      case 'estate_blast_radius': {
        if (typeof args.cve_id === 'string' && args.cve_id.trim()) {
          return JSON.stringify(this.store.getEstateBlastRadius(args.cve_id.trim()), null, 2);
        }
        if (typeof args.package === 'string' && args.package.trim()) {
          const { ecosystem, name: pkgName } = parsePackageRef(args.package);
          return JSON.stringify(this.store.getPackageDetail(ecosystem, pkgName), null, 2);
        }
        throw new Error('Provide cve_id or package');
      }

      case 'sync_connector': {
        const connector = String(args.connector).trim();
        if (!isValidConnectorId(connector)) throw new Error(`Unknown connector: ${connector || '(empty)'}`);
        const res = await runConnectorSync(this.store, connector, {
          target: args.target as string | undefined,
          org: args.org as string | undefined,
          fetchFn: this.fetchFn,
        });
        return JSON.stringify(res, null, 2);
      }

      case 'sentinel_export': {
        if (Boolean(args.push)) {
          const res = await pushToSentinel(this.store, {
            target: normalizeSentinelPushTarget(args.target as string | undefined),
            watchlistAlias: args.watchlist_alias as string | undefined,
            fetchFn: this.fetchFn,
          });
          return JSON.stringify(res, null, 2);
        }
        return exportSentinelArtifact(this.store, (args.artifact as string | undefined) ?? 'kql', {
          watchlistAlias: args.watchlist_alias as string | undefined,
          kqlFormat: 'markdown',
        });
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
          `${JSON.stringify(rpcErr(null, -32700, `Parse error: ${err instanceof Error ? err.message : String(err)}`))}\n`,
        );
      }
    })();
  });
}
