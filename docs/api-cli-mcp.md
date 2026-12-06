# REST API, Markdown Twins, CLI & MCP Reference

Every GET endpoint in Ironbark returns JSON by default and **Markdown** when you append `.md` to the path or pass `Accept: text/markdown`.

---

## HTTP access and scan outcomes

HTTP clients authenticate with a Bearer token or HTTP Basic user `ironbark` and the token as password. Configure the mandatory admin token and optional read token in the server environment. Read access includes cached REST reads and cached MCP tools. Live checks, ingestion, connector sync, and deletes require the admin role. Browser requests must originate from the service origin. Configure `IRONBARK_PUBLIC_ORIGIN` for TLS termination at a reverse proxy.

A gated scan exits 2 on a confirmed threshold breach and 3 when evidence is insufficient to pass. JSON reports include `complete`, `kevAvailable`, and incomplete package sources. Cached scans use recorded coverage for each package version. An unqueried version has an undetermined verdict. A live upload with incomplete package checks preserves the active snapshot. An offline CVE cache miss returns an error without contacting providers.

On first open, existing SQLite stores rebuild their search index, reconcile repository summaries, and migrate advisory keys. Ambiguous exact-version rows remain marked as legacy until a live check for that package can rehydrate the observation. Defender machine–CVE associations begin with the next complete Defender collection.

## REST API Endpoints

| Route | Description |
| --- | --- |
| `GET /healthz` | Public liveness response |
| `GET /llms.txt` | Agent discovery map |
| `GET /v1/getting-started(.md)` | Getting started guide (JSON / Markdown) |
| `GET /v1/guide(.md)` | Short API guide |
| `GET /v1/openapi.json` | OpenAPI 3.1 contract |
| `GET /v1/tools` | JSON-Schema tool definitions for LLM callers |
| `GET /v1/index(.md)` | Estate KPIs, top repos, runtime assets, escalations, and live incidents |
| `GET /v1/search(.md)?q=...` | FTS5 full-text search (`?type=cve\|repository\|package\|asset\|incident`) |
| `GET /v1/repositories(.md)` | Filterable repositories (`?platform=`, `?severity=`, `?q=`) |
| `GET /v1/repositories/{platform}/{owner}/{name}(.md)` | Full repository context, Defender posture, linked assets, SBOM verdicts |
| `DELETE /v1/repositories/{platform}/{owner}/{name}` | Delete a repository and its repo-scoped SBOMs from the estate (admin) |
| `GET /v1/repositories/{platform}/{owner}/{name}/stack(.md)` | Repository package verdict list (`?live=true`) |
| `GET /v1/repositories/{platform}/{owner}/{name}/sarif` | SARIF v2.1.0 report for GitHub Security / Defender for DevOps |
| `GET /v1/cves(.md)` | Filterable CVEs (`?severity=`, `?kev=true`, `?msrc=true`, `?pwnwatch=true`, `?cvenow_critical=true`, `?consensus=divergent_severity`) |
| `GET /v1/cves/{cveId}(.md)?live=true` | 10-database CVE correlation + `cve.now` `agentPrompt` + Estate Blast Radius |
| `GET /v1/incidents(.md)` | Unified `pwn.watch`, `cve.now` & Microsoft Sentinel incidents (`?source=pwnwatch\|cvenow\|sentinel`, `?category=`, `?status=`, `?tag=`, `?in_estate=true`) |
| `GET /v1/incidents/{id}(.md)` | Single incident detail |
| `GET /v1/packages(.md)` | Estate package inventory (`?ecosystem=`, `?status=affected\|clean`, `?q=`) |
| `GET /v1/packages/{ecosystem}/{name}(.md)` | Package advisories & occurrences (supports `@scope/pkg` and `golang.org/x/net`) |
| `GET /v1/assets(.md)` | Defender XDR / Cloud runtime assets (`?source=`, `?exposure=`) |
| `GET /v1/assets/{id}(.md)` | Asset inventory & linked repo |
| `GET /v1/stack(.md)?p=...&live=true` | Check comma-separated packages (`?format=json\|md\|sarif`) |
| `POST /v1/stack` | Evaluate uploaded/pasted SBOM or package array (`{ content, filename, live, ingest, repository }`) |
| `GET /v1/sboms` / `POST /v1/sboms` | List or ingest SBOM / MSDO SARIF documents |
| `DELETE /v1/sboms/{id}` | Delete an ingested SBOM and restore predecessor repository snapshot (admin) |
| `GET /v1/sboms/{id}/sarif` | SARIF v2.1.0 export for an ingested SBOM |
| `GET /v1/connectors` | List status of all 9 source, SIEM & intelligence connectors |
| `POST /v1/connectors/{id}/sync` | Trigger live sync (`pwnwatch`, `cvenow`, `kev`, `msrc`, `github`, `defender-devops`, `defender-xdr`, `azure-devops`, `sentinel`) (admin) |
| `GET /v1/sentinel/watchlist(.md)` | Export Microsoft Sentinel Watchlist CSV (`itemsSearchKey=CveId`; `?format=json` optional) |
| `GET /v1/sentinel/stix` | Export STIX 2.1 Threat Intelligence bundle for Microsoft Sentinel TI Upload API |
| `GET /v1/sentinel/logs` | Preview `IronbarkFindings_CL` payload for Azure Monitor Logs Ingestion API (DCR) |
| `GET /v1/sentinel/kql(.md)` | Generate estate-scoped KQL hunting & analytic queries (`?watchlist=`, `?table=`) |
| `POST /v1/sentinel/push` | Push live to Microsoft Sentinel (`{ target: "logs"\|"watchlist"\|"ti"\|"all", watchlistAlias?, streamName? }`) (admin) |
| `GET /v1/feed` | Escalation feed (`?format=rss\|atom\|json&scope=estate\|all&severity=`) |

---

## CLI Reference

```sh
ironbark serve [--port 8788] [--host 127.0.0.1] [--no-seed]
ironbark scan <path> [--live|--offline] [--format table|md|json|sarif] [--ingest] [--repo owner/name] [--fail-on critical|high|medium|low] [--fail-on-kev]
ironbark cve <CVE-ID> [--offline] [--format md|json]
ironbark incidents [--live] [--tag microsoft] [--in-estate] [--format md|json]
ironbark sync <pwnwatch|cvenow|kev|msrc|github|defender-devops|defender-xdr|azure-devops|sentinel> [--repo owner/name] [--org org] [--use-gh-auth]
ironbark sentinel <export|push> [--target logs|watchlist|ti|kql|all] [--watchlist alias] [--stream name] [--out path]
ironbark mcp [--no-seed]
ironbark seed
```

---

## MCP Tools & Resources (`/mcp` HTTP & `ironbark mcp` Stdio)

| Tool | Description |
| --- | --- |
| `get_security_context` | Fetch context for a `cve`, `repository`, `package`, `asset`, `incident`, or `dataset` |
| `search_security_context` | FTS5 search across all indexed entities |
| `analyze_sbom` | Parse and correlate any SBOM, lockfile, or package list across the 10 databases |
| `correlate_cve` | Run live 10-database CVE correlation + estate blast radius |
| `list_live_incidents` | Query `pwn.watch`, `cve.now`, and Microsoft Sentinel incidents |
| `estate_blast_radius` | Find exposed repos and Defender assets for a `cve_id` or `ecosystem/name` package |
| `sync_connector` | Sync any configured source, SIEM, or public threat feed (admin) |
| `sentinel_export` | Export estate KQL, Watchlist CSV, STIX 2.1 bundle, or DCR logs payload — or push live with `push: true` (admin) |

MCP Resources: `ironbark://index`, `ironbark://guide`, `ironbark://getting-started`, `ironbark://incidents`, `ironbark://sentinel`.
