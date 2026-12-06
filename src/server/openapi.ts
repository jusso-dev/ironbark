export function buildToolDefinitions() {
  return {
    tools: [
      {
        name: 'get_security_context',
        description:
          'Fetch complete security context for a CVE, repository, package, Defender runtime asset, live incident, or overall dataset.',
        inputSchema: {
          type: 'object',
          properties: {
            type: {
              type: 'string',
              enum: ['cve', 'repository', 'package', 'asset', 'incident', 'dataset'],
            },
            id: { type: 'string', description: 'CVE id, repo id (github:owner/name), package (nuget/System.Text.Json), asset id, or incident slug' },
            live: { type: 'boolean', description: 'Query all 10 live upstream CVE databases' },
          },
          required: ['type'],
        },
      },
      {
        name: 'search_security_context',
        description: 'Full-text search across CVEs, Microsoft/GitHub repositories, Defender assets, packages, and live incidents.',
        inputSchema: {
          type: 'object',
          properties: {
            query: { type: 'string' },
            entity_type: { type: 'string', enum: ['cve', 'repository', 'package', 'asset', 'incident'] },
            limit: { type: 'integer' },
          },
          required: ['query'],
        },
      },
      {
        name: 'analyze_sbom',
        description:
          'Parse and evaluate an SBOM (SPDX 2.2/2.3, Microsoft sbom-tool, CycloneDX), .NET/polyglot lockfile, or package list across OSV, cve.now, SecurityContext, MSRC, KEV, EPSS, and pwn.watch.',
        inputSchema: {
          type: 'object',
          properties: {
            content: { type: 'string', description: 'Raw SBOM, lockfile, or newline-separated PURL/package list' },
            packages: { type: 'array', items: { type: 'string' }, description: 'Array of pkg: or ecosystem/name@version strings' },
            filename: { type: 'string' },
            live: { type: 'boolean', default: true },
            ingest: { type: 'boolean', default: false },
            repository: { type: 'string', description: 'Optional owner/name when ingest=true' },
          },
        },
      },
      {
        name: 'correlate_cve',
        description:
          'Query and merge 10 CVE & incident databases (MSRC, cve.now, pwn.watch, SecurityContext, OSV, GHSA, NVD, MITRE CVE 5.2, CISA KEV, FIRST EPSS) for a single CVE and return estate blast radius.',
        inputSchema: {
          type: 'object',
          properties: {
            cve_id: { type: 'string' },
            live: { type: 'boolean', default: true },
          },
          required: ['cve_id'],
        },
      },
      {
        name: 'list_live_incidents',
        description: 'List live pwn.watch incidents, cve.now early warnings, and Microsoft Sentinel SIEM incidents correlated against the ingested estate.',
        inputSchema: {
          type: 'object',
          properties: {
            source: { type: 'string', enum: ['pwnwatch', 'cvenow', 'sentinel'] },
            tag: { type: 'string' },
            in_estate: { type: 'boolean' },
          },
        },
      },
      {
        name: 'estate_blast_radius',
        description: 'Find which ingested repositories and Microsoft Defender runtime assets are exposed to a CVE or package.',
        inputSchema: {
          type: 'object',
          properties: {
            cve_id: { type: 'string' },
            package: { type: 'string', description: 'Format: ecosystem/name e.g. nuget/Azure.Identity' },
          },
        },
      },
      {
        name: 'sync_connector',
        description: 'Trigger live sync for pwn.watch, cve.now, CISA KEV, MSRC, GitHub, Defender for Cloud, Defender XDR, Azure DevOps, or Microsoft Sentinel.',
        inputSchema: {
          type: 'object',
          properties: {
            connector: {
              type: 'string',
              enum: ['pwnwatch', 'cvenow', 'kev', 'msrc', 'github', 'defender-devops', 'defender-xdr', 'azure-devops', 'sentinel'],
            },
            target: { type: 'string', description: 'For GitHub: owner/name' },
            org: { type: 'string', description: 'For GitHub: organization or user' },
          },
          required: ['connector'],
        },
      },
      {
        name: 'sentinel_export',
        description:
          'Generate Microsoft Sentinel artifacts (KQL queries, Watchlist CSV, STIX 2.1 Threat Intel bundle, or IronbarkFindings_CL Logs Ingestion payload), or push live to Microsoft Sentinel when push=true (admin only).',
        inputSchema: {
          type: 'object',
          properties: {
            artifact: {
              type: 'string',
              enum: ['kql', 'watchlist', 'stix', 'logs'],
              description: 'Export format to generate (used when push is false).',
            },
            push: {
              type: 'boolean',
              default: false,
              description: 'When true (admin only), pushes live to Microsoft Sentinel DCR/Watchlist/STIX TI APIs.',
            },
            target: {
              type: 'string',
              enum: ['logs', 'watchlist', 'ti', 'all'],
              default: 'all',
              description: 'Live push destination when push=true.',
            },
            watchlist_alias: { type: 'string' },
          },
        },
      },
    ],
  };
}

export function buildOpenApiSpec() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Ironbark API',
      version: '0.1.0',
      description:
        'Microsoft Defender & GitHub Security SBOM intelligence platform correlating 10 CVE & incident databases (MSRC, cve.now, pwn.watch, SecurityContext, OSV, GHSA, NVD, MITRE CVE, CISA KEV, FIRST EPSS). Append .md to any GET route for Markdown.',
    },
    security: [{ bearerAuth: [] }, { browserLogin: [] }],
    components: { securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer' },
      browserLogin: { type: 'http', scheme: 'basic' },
    } },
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
}
