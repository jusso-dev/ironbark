# Microsoft Sentinel Integration Guide

Ironbark integrates bidirectionally with **Microsoft Sentinel** across all five official Microsoft Sentinel & Azure Monitor API surfaces: **Incidents REST API**, **Log Analytics KQL Query API**, **Azure Monitor Logs Ingestion API (DCR / DCE)**, **Sentinel Watchlists API**, and **Sentinel Threat Intelligence STIX 2.1 Upload API**.

---

## Architecture & Data Flow

```mermaid
flowchart LR
  subgraph Ironbark["Ironbark Engine"]
    DB[("SQLite + FTS5 Estate Store")]
    EXP["Sentinel Exporters<br/>(DCR JSON · Watchlist CSV · STIX 2.1 · KQL)"]
    SYNC["Sentinel Pull Sync"]
  end

  subgraph Sentinel["Microsoft Sentinel & Azure Monitor"]
    INC["Microsoft.SecurityInsights/incidents<br/>(api-version=2024-09-01)"]
    KQL["Log Analytics Query API<br/>(api.loganalytics.azure.com)"]
    DCR["Logs Ingestion API (DCE/DCR)<br/>(api-version=2023-01-01) -> IronbarkFindings_CL"]
    WL["Sentinel Watchlists API<br/>(api-version=2024-09-01) -> _GetWatchlist()"]
    TI["Sentinel TI Upload API<br/>(api-version=2024-02-01-preview) -> STIX 2.1"]
    SOAR["Logic App SOAR Playbook"]
  end

  INC --> SYNC --> DB
  KQL --> SYNC
  DB --> EXP
  EXP -->|gzip chunks < 1MB| DCR
  EXP -->|rawContent CSV| WL
  EXP -->|batches <= 100| TI
  SOAR -->|GET /v1/cves/{cveId}.md?live=true| Ironbark
```

---

## 1. Entra ID Authentication & RBAC Matrix

All Microsoft Sentinel integrations use **Microsoft Entra ID (OAuth 2.0 Client Credentials)** — legacy workspace shared keys are never used. You can reuse `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET` or set dedicated `SENTINEL_*` overrides.

| Capability | Endpoint | OAuth 2.0 Scope | Minimum Azure RBAC Role | Scope Target |
| --- | --- | --- | --- | --- |
| **Pull Sentinel Incidents** | `GET https://management.azure.com/.../Microsoft.SecurityInsights/incidents?api-version=2024-09-01` | `https://management.azure.com/.default` | `Microsoft Sentinel Reader` | Log Analytics Workspace |
| **Sync Sentinel Watchlists** | `PUT https://management.azure.com/.../Microsoft.SecurityInsights/watchlists/{alias}?api-version=2024-09-01` | `https://management.azure.com/.default` | `Microsoft Sentinel Contributor` | Log Analytics Workspace |
| **Upload STIX 2.1 Threat Intel** | `POST https://api.ti.sentinel.azure.com/workspaces/{workspaceId}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview` | `https://management.azure.com/.default` | `Microsoft Sentinel Contributor` | Log Analytics Workspace |
| **Push Custom Logs (DCR/DCE)** | `POST https://<dce>.ingest.monitor.azure.com/dataCollectionRules/{dcrId}/streams/{stream}?api-version=2023-01-01` | `https://monitor.azure.com/.default` | `Monitoring Metrics Publisher` | Data Collection Rule (DCR) |
| **Run Log Analytics KQL Queries** | `POST https://api.loganalytics.azure.com/v1/workspaces/{workspaceId}/query` | `https://api.loganalytics.azure.com/.default` | `Log Analytics Reader` | Log Analytics Workspace |

### Environment Variables

```sh
# Entra ID Identity (falls back to AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET)
SENTINEL_TENANT_ID=<tenant-guid>
SENTINEL_CLIENT_ID=<app-client-id>
SENTINEL_CLIENT_SECRET=<client-secret>

# Workspace ARM coordinates (Incidents pull + Watchlists push)
SENTINEL_SUBSCRIPTION_ID=<subscription-guid>
SENTINEL_RESOURCE_GROUP=<resource-group-name>
SENTINEL_WORKSPACE_NAME=<log-analytics-workspace-name>

# Workspace GUID (Log Analytics KQL Query + STIX 2.1 Threat Intel upload)
SENTINEL_WORKSPACE_ID=<workspace-guid>

# Azure Monitor Logs Ingestion API (DCR / DCE)
SENTINEL_DCE_ENDPOINT=https://<dce-name>.<region>.ingest.monitor.azure.com
SENTINEL_DCR_IMMUTABLE_ID=dcr-<32-hex-chars>
SENTINEL_DCR_STREAM_NAME=Custom-IronbarkFindings_CL
SENTINEL_WATCHLIST_ALIAS=IronbarkEstateVulnerabilities
```

---

## 2. Provision Custom Table, DCE & DCR (`IronbarkFindings_CL`)

Deploy [`../examples/sentinel/dcr-ironbark-custom-table.json`](../examples/sentinel/dcr-ironbark-custom-table.json) into your Sentinel resource group:

```sh
az deployment group create \
  --resource-group "$SENTINEL_RESOURCE_GROUP" \
  --template-file examples/sentinel/dcr-ironbark-custom-table.json \
  --parameters workspaceName="$SENTINEL_WORKSPACE_NAME"
```

The deployment outputs `sentinelDceEndpoint`, `sentinelDcrImmutableId`, and `sentinelDcrStreamName` (`Custom-IronbarkFindings_CL`). Assign **Monitoring Metrics Publisher** to your Entra ID service principal on the created DCR resource.

### `IronbarkFindings_CL` Schema

| Column | Type | Description |
| --- | --- | --- |
| `TimeGenerated` | `datetime` | UTC timestamp of finding or escalation |
| `RecordType` | `string` | `cve_exposure`, `escalation`, or `live_incident` |
| `CveId` | `string` | Canonical CVE or `MAL-*` advisory identifier |
| `Title` | `string` | Vulnerability or incident summary |
| `Severity` | `string` | `critical`, `high`, `medium`, `low`, `none` |
| `CvssScore` / `EpssScore` | `real` | Canonical CVSS score and FIRST EPSS 30-day probability |
| `CisaKev` / `PwnWatchLive` | `boolean` | Active exploitation flags |
| `MsrcExploitability` / `MsrcKbArticles` | `string` | Microsoft Exploitability Index & semicolon-separated KB IDs |
| `ConsensusStatus` | `string` | `consensus`, `divergent_severity`, or `single_source` |
| `AffectedRepoCount` / `AffectedAssetCount` | `int` | Count of impacted repositories and Defender runtime assets |
| `AffectedRepos` / `AffectedAssets` | `string` | Semicolon-delimited affected repo slugs and endpoint/cluster names |
| `PackagePurls` / `FixedVersions` | `string` | Impacted `ecosystem/name@version` tuples and recommended upgrade targets |
| `SourceUrl` | `string` | Canonical NVD/advisory reference URL |

### Ingestion Safeguards

- Ironbark validates that `SENTINEL_DCE_ENDPOINT` uses `https://` and resolves to an official `*.ingest.monitor.azure.com` (or `.us`/`.cn`) host.
- Payloads are automatically partitioned below the Azure Monitor **1 MB per-request limit** and sent with `Content-Encoding: gzip`.

---

## 3. Sentinel Watchlists (`IronbarkEstateVulnerabilities`)

Push Ironbark's estate CVE exposure directly into a Sentinel Watchlist so any Analytic Rule or Hunting Query can join `_GetWatchlist('IronbarkEstateVulnerabilities')`:

- **Search Key (`itemsSearchKey`)**: `CveId`
- **Format**: RFC-4180 CSV uploaded via `PUT .../providers/Microsoft.SecurityInsights/watchlists/{alias}?api-version=2024-09-01` (`numberOfLinesToSkip: 0`).
- **Offline CSV Export**: `GET /v1/sentinel/watchlist` or `ironbark sentinel export --target watchlist --out watchlist.csv`
- **Live Sync**: `POST /v1/sentinel/push` (`{ "target": "watchlist" }`) or `ironbark sentinel push --target watchlist`

---

## 4. STIX 2.1 Threat Intelligence Upload API

Ironbark generates deterministic **STIX 2.1** bundles containing:
- `identity` — Ironbark SBOM Security Intelligence
- `vulnerability` — Estate-matched KEV, critical, or `pwn.watch` live CVEs (with NVD & MSRC external references)
- `indicator` — Software patterns (`[software:name = '...' AND software:version = '...']`) with calibrated confidence scores (`95` for KEV, `85` for Critical, `70` otherwise)
- `relationship` — `indicates` edges from `indicator` -> `vulnerability`

Objects are uploaded in batches of `<= 100` (Sentinel's per-request cap) to:

```http
POST https://api.ti.sentinel.azure.com/workspaces/{workspaceId}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview
```

with body `{ "sourcesystem": "Ironbark", "stixobjects": [ ... ] }`.

---

## 5. Pulling Sentinel Incidents & KQL SecurityAlerts into Ironbark

Run `ironbark sync sentinel` (or `POST /v1/connectors/sentinel/sync` or click **Run Sync** on the **Connectors** page):

1. Paginates `Microsoft.SecurityInsights/incidents?api-version=2024-09-01&$top=100&$orderby=properties/createdTimeUtc desc` with strict `https://management.azure.com` `nextLink` validation.
2. When `SENTINEL_WORKSPACE_ID` is configured, executes a read-only KQL query via `https://api.loganalytics.azure.com/v1/workspaces/{workspaceId}/query` for `SecurityAlert` rows referencing CVEs over the last 7 days.
3. Extracts CVE IDs from titles, descriptions, labels, and `ExtendedProperties`, persisting records into Ironbark's `incidents` store (`source: "sentinel"`, `category: "siem-incident"`) so they automatically compute **`inEstate`**, **`matchedRepoIds`**, and **`matchedAssetIds`**.

---

## 6. Analytic Rules, Hunting Queries & SOAR Playbook

All ready-to-deploy Sentinel content lives in [`../examples/sentinel/`](../examples/sentinel/):

| Artifact | Path | Purpose |
| --- | --- | --- |
| **Custom Table + DCE + DCR** | [`examples/sentinel/dcr-ironbark-custom-table.json`](../examples/sentinel/dcr-ironbark-custom-table.json) | Provisions `IronbarkFindings_CL` and `Custom-IronbarkFindings_CL` stream |
| **3 Scheduled Analytic Rules** | [`examples/sentinel/analytic-rules-ironbark.json`](../examples/sentinel/analytic-rules-ironbark.json) | `apiVersion: 2025-09-01` rules with `entityMappings` & `customDetails` (KEV in Estate, SecurityAlert + Watchlist join, `MAL-*` Supply-Chain Malware) |
| **KQL Hunting Pack** | [`examples/sentinel/hunting-queries.kql`](../examples/sentinel/hunting-queries.kql) | 5 production KQL queries covering `IronbarkFindings_CL`, `_GetWatchlist`, `SecurityIncident` -> `SecurityAlert` joins, `DeviceTvmSoftwareVulnerabilities`, `ThreatIntelligenceIndicator`, and `AzureDevOpsAuditing` |
| **SOAR Enrichment Playbook** | [`examples/sentinel/playbook-enrich-incident.json`](../examples/sentinel/playbook-enrich-incident.json) | Azure Logic App triggered on Sentinel Incident creation; queries `GET /v1/cves/{cveId}.md?live=true` and posts 10-database consensus & MSRC KB remediation as an incident comment |

### Deploy Analytic Rules

```sh
az deployment group create \
  --resource-group "$SENTINEL_RESOURCE_GROUP" \
  --template-file examples/sentinel/analytic-rules-ironbark.json \
  --parameters workspaceName="$SENTINEL_WORKSPACE_NAME"
```

---

## 7. CLI, REST & MCP Commands

```sh
# Pull Microsoft Sentinel incidents & KQL SecurityAlert CVE matches
node ./bin/ironbark.mjs sync sentinel

# Export estate-scoped Sentinel artifacts locally (works offline, zero Azure keys)
node ./bin/ironbark.mjs sentinel export --target kql
node ./bin/ironbark.mjs sentinel export --target watchlist --out ironbark-watchlist.csv
node ./bin/ironbark.mjs sentinel export --target stix --out ironbark-stix.json
node ./bin/ironbark.mjs sentinel export --target logs --out ironbark-logs.json

# Push live to Microsoft Sentinel (DCR Logs, Watchlist, and/or STIX TI)
node ./bin/ironbark.mjs sentinel push --target all
node ./bin/ironbark.mjs sentinel push --target logs
node ./bin/ironbark.mjs sentinel push --target watchlist
node ./bin/ironbark.mjs sentinel push --target ti
```

- **REST Endpoints**: `GET /v1/sentinel/kql(.md)`, `GET /v1/sentinel/watchlist(.md)`, `GET /v1/sentinel/stix`, `GET /v1/sentinel/logs`, `POST /v1/sentinel/push` (admin role required for `push`).
- **MCP**: Tool `sentinel_export` (`artifact: "kql" | "watchlist" | "stix" | "logs"`, or `push: true` with admin role), tool `sync_connector` (`connector: "sentinel"`), and resource `ironbark://sentinel`.
