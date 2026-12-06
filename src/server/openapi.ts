import { z } from 'zod';
import { APP_VERSION, CONNECTOR_IDS } from '../types.js';

export interface McpToolSpec<T extends z.ZodType = z.ZodType> {
  name: string;
  description: string;
  readAllowed: boolean;
  schema: T;
}

export const MCP_TOOL_SPECS = [
  {
    name: 'get_security_context',
    description:
      'Fetch complete security context for a CVE, repository, package, Defender runtime asset, live incident, or overall dataset.',
    readAllowed: true,
    schema: z.object({
      type: z.enum(['cve', 'repository', 'package', 'asset', 'incident', 'dataset']),
      id: z.string().describe('CVE id, repo id (github:owner/name), package (nuget/System.Text.Json), asset id, or incident slug').optional(),
      live: z.boolean().describe('Query all 10 live upstream CVE databases').optional(),
    }),
  },
  {
    name: 'search_security_context',
    description: 'Full-text search across CVEs, Microsoft/GitHub repositories, Defender assets, packages, and live incidents.',
    readAllowed: true,
    schema: z.object({
      query: z.string().min(1),
      entity_type: z.enum(['cve', 'repository', 'package', 'asset', 'incident']).optional(),
      limit: z.number().int().optional(),
    }),
  },
  {
    name: 'analyze_sbom',
    description:
      'Parse and evaluate an SBOM (SPDX 2.2/2.3, Microsoft sbom-tool, CycloneDX), .NET/polyglot lockfile, or package list across OSV, cve.now, SecurityContext, MSRC, KEV, EPSS, and pwn.watch.',
    readAllowed: true,
    schema: z.object({
      content: z.string().describe('Raw SBOM, lockfile, or newline-separated PURL/package list').optional(),
      packages: z.array(z.string()).describe('Array of pkg: or ecosystem/name@version strings').optional(),
      filename: z.string().optional(),
      live: z.boolean().default(true),
      ingest: z.boolean().default(false),
      repository: z.string().describe('Optional owner/name when ingest=true').optional(),
    }),
  },
  {
    name: 'correlate_cve',
    description:
      'Query and merge 10 CVE & incident databases (MSRC, cve.now, pwn.watch, SecurityContext, OSV, GHSA, NVD, MITRE CVE 5.2, CISA KEV, FIRST EPSS) for a single CVE and return estate blast radius.',
    readAllowed: true,
    schema: z.object({
      cve_id: z.string(),
      live: z.boolean().default(true),
    }),
  },
  {
    name: 'list_live_incidents',
    description: 'List live pwn.watch incidents, cve.now early warnings, and Microsoft Sentinel SIEM incidents correlated against the ingested estate.',
    readAllowed: true,
    schema: z.object({
      source: z.enum(['pwnwatch', 'cvenow', 'sentinel']).optional(),
      tag: z.string().optional(),
      in_estate: z.boolean().optional(),
    }),
  },
  {
    name: 'estate_blast_radius',
    description: 'Find which ingested repositories and Microsoft Defender runtime assets are exposed to a CVE or package.',
    readAllowed: true,
    schema: z.object({
      cve_id: z.string().optional(),
      package: z.string().describe('Format: ecosystem/name e.g. nuget/Azure.Identity').optional(),
    }),
  },
  {
    name: 'sync_connector',
    description: 'Trigger live sync for pwn.watch, cve.now, CISA KEV, MSRC, GitHub, Defender for Cloud, Defender XDR, Azure DevOps, or Microsoft Sentinel.',
    readAllowed: false,
    schema: z.object({
      connector: z.enum(CONNECTOR_IDS),
      target: z.string().describe('For GitHub: owner/name').optional(),
      org: z.string().describe('For GitHub: organization or user').optional(),
    }),
  },
  {
    name: 'sentinel_export',
    description:
      'Generate Microsoft Sentinel artifacts (KQL queries, Watchlist CSV, STIX 2.1 Threat Intel bundle, or IronbarkFindings_CL Logs Ingestion payload), or push live to Microsoft Sentinel when push=true (admin only).',
    readAllowed: true,
    schema: z.object({
      artifact: z.enum(['kql', 'watchlist', 'stix', 'logs']).describe('Export format to generate (used when push is false).').optional(),
      push: z.boolean().default(false).describe('When true (admin only), pushes live to Microsoft Sentinel DCR/Watchlist/STIX TI APIs.'),
      target: z.enum(['logs', 'watchlist', 'ti', 'all']).default('all').describe('Live push destination when push=true.'),
      watchlist_alias: z.string().optional(),
    }),
  },
] as const satisfies readonly McpToolSpec[];

export const MCP_TOOLS_BY_NAME = new Map<string, McpToolSpec>(MCP_TOOL_SPECS.map((t) => [t.name, t]));

function toMcpInputSchema(schema: z.ZodType): Record<string, unknown> {
  const json = z.toJSONSchema(schema, { io: 'input' }) as Record<string, unknown>;
  const { $schema: _omit, ...rest } = json;
  return rest;
}

const TOOL_DEFINITIONS = {
  tools: MCP_TOOL_SPECS.map((t) => ({
    name: t.name,
    description: t.description,
    inputSchema: toMcpInputSchema(t.schema),
  })),
};

const OPENAPI_SPEC = {
  openapi: '3.1.0',
  info: {
    title: 'Ironbark API',
    version: APP_VERSION,
    description:
      'Microsoft Defender & GitHub Security SBOM intelligence platform correlating 10 CVE & incident databases (MSRC, cve.now, pwn.watch, SecurityContext, OSV, GHSA, NVD, MITRE CVE, CISA KEV, FIRST EPSS). Append .md to any GET route for Markdown.',
  },
  security: [{ bearerAuth: [] }, { browserLogin: [] }],
  components: {
    securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer' },
      browserLogin: { type: 'http', scheme: 'basic' },
    },
  },
  paths: {
    '/v1/index': { get: { summary: 'Estate dataset summary & counts' } },
    '/v1/getting-started': { get: { summary: 'Getting started guide (JSON or .md)' } },
    '/v1/guide': { get: { summary: 'API & tool reference guide (JSON or .md)' } },
    '/v1/search': { get: { summary: 'FTS5 search across CVEs, repos, packages, assets, incidents' } },
    '/v1/repositories': { get: { summary: 'List GitHub & Azure DevOps repositories' } },
    '/v1/repositories/{platform}/{owner}/{name}': {
      get: { summary: 'Repository security context & SBOM verdicts' },
      delete: { summary: 'Delete a repository and its repo-scoped SBOMs from the estate' },
    },
    '/v1/repositories/{platform}/{owner}/{name}/stack': { get: { summary: 'Repository package verdict list' } },
    '/v1/repositories/{platform}/{owner}/{name}/sarif': { get: { summary: 'Repository SARIF v2.1.0 findings export' } },
    '/v1/cves': { get: { summary: 'List correlated CVEs' } },
    '/v1/cves/{cveId}': { get: { summary: '10-database CVE correlation + estate blast radius' } },
    '/v1/incidents': { get: { summary: 'List pwn.watch, cve.now, and Microsoft Sentinel incidents' } },
    '/v1/incidents/{id}': { get: { summary: 'Single incident detail' } },
    '/v1/packages': { get: { summary: 'List ingested estate packages' } },
    '/v1/packages/{ecosystem}/{name}': { get: { summary: 'Package advisories & estate usage' } },
    '/v1/assets': { get: { summary: 'List Defender XDR & Defender for Cloud runtime assets' } },
    '/v1/assets/{id}': { get: { summary: 'Single Defender runtime asset inventory & linked repo' } },
    '/v1/stack': {
      get: { summary: 'Check package versions via query parameter p=' },
      post: { summary: 'Evaluate pasted SBOM or lockfile' },
    },
    '/v1/sboms': {
      get: { summary: 'List ingested SBOMs' },
      post: { summary: 'Ingest SBOM or MSDO SARIF into estate' },
    },
    '/v1/sboms/{id}': {
      delete: { summary: 'Delete an ingested SBOM and recalculate repository latest SBOM' },
    },
    '/v1/sboms/{id}/sarif': { get: { summary: 'SARIF v2.1.0 export for an ingested SBOM' } },
    '/v1/connectors': { get: { summary: 'List Microsoft, Sentinel, GitHub, Azure DevOps, and threat-feed connector statuses' } },
    '/v1/connectors/{id}/sync': { post: { summary: 'Trigger live connector sync' } },
    '/v1/sentinel/watchlist': { get: { summary: 'Export Microsoft Sentinel Watchlist CSV (itemsSearchKey=CveId)' } },
    '/v1/sentinel/stix': { get: { summary: 'Export STIX 2.1 Threat Intelligence bundle for Microsoft Sentinel TI Upload API' } },
    '/v1/sentinel/logs': { get: { summary: 'Preview IronbarkFindings_CL payload for Azure Monitor Logs Ingestion API (DCR)' } },
    '/v1/sentinel/kql': { get: { summary: 'Generate estate-scoped KQL hunting & analytic queries for Microsoft Sentinel' } },
    '/v1/sentinel/push': { post: { summary: 'Push estate findings live to Microsoft Sentinel (DCR Logs, Watchlist, and/or STIX TI)' } },
    '/v1/feed': { get: { summary: 'RSS, Atom, or JSON escalation feed' } },
    '/mcp': { post: { summary: 'Model Context Protocol (JSON-RPC 2.0)' } },
  },
};

export function buildToolDefinitions() {
  return TOOL_DEFINITIONS;
}

export function buildOpenApiSpec() {
  return OPENAPI_SPEC;
}
