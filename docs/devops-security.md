# Azure DevOps, GitHub GHAS & Microsoft Defender for DevOps Guide

This guide documents every Microsoft DevSecOps integration implemented in Ironbark — covering **Azure DevOps Services**, **GitHub Advanced Security for Azure DevOps (GHAzDO)**, **Microsoft Defender for Cloud DevOps Security (ARM + Azure Resource Graph)**, **Microsoft Security DevOps (`MSDO`) SARIF**, **Microsoft `sbom-tool` / `ManifestGeneratorTask@0`**, and **GitHub Advanced Security (GHAS)**.

---

## 1. Azure DevOps Services & GHAzDO (`azure-devops` Connector)

### Authentication (Entra ID Preferred over PAT)

Ironbark supports **Microsoft Entra ID OAuth 2.0** (recommended by Microsoft over long-lived PATs) as well as Personal Access Tokens:

1. **Entra ID Service Principal (Recommended)**
   - Add your Entra ID App Registration as a member of your Azure DevOps organization with **Basic** access (or appropriate project Reader permissions) and repository **Contributor** access if reading GHAzDO alerts.
   - Ironbark requests an OAuth 2.0 Bearer token using the official Azure DevOps Services resource scope:
     ```text
     499b84ac-1321-427f-aa17-267ca6975798/.default
     ```
   - Set `AZDO_ORG_URL` and `AZDO_TENANT_ID` / `AZDO_CLIENT_ID` / `AZDO_CLIENT_SECRET` (or fallback `AZURE_*`, or a pre-issued `AZDO_ACCESS_TOKEN`).

2. **Personal Access Token (PAT)**
   - Set `AZDO_ORG_URL` and `AZDO_PAT` with scopes:
     - `Code (Read)` — enumerate Git repositories
     - `Build (Read)` — query completed builds & download `_manifest` / `CodeAnalysisLogs` artifacts
     - `Advanced Security (Read)` (`vso.advsec`) — pull GHAzDO alerts from `advsec.dev.azure.com`

### Multi-Project Discovery & Continuation Tokens

- Set `AZDO_PROJECT=MyProject` for one project, `AZDO_PROJECTS=ProjA,ProjB` for multiple projects, or omit both to auto-discover every project via `GET {orgUrl}/_apis/projects?api-version=7.1`.
- All list endpoints follow Azure DevOps **`x-ms-continuationtoken`** response headers automatically (passing `&continuationToken=...` on subsequent pages).

### Build Artifact Extraction (`_manifest` ZIP & `CodeAnalysisLogs` SARIF)

Per the Azure DevOps Build Artifacts REST API (`GET .../_apis/build/builds/{buildId}/artifacts?artifactName=_manifest&api-version=7.1`), `resource.downloadUrl` returns a **ZIP archive** (`?format=zip`). Ironbark handles every artifact delivery format automatically:

1. Direct JSON/SARIF URLs when returned by custom containers.
2. Single-file retrieval (`?format=file&subPath=/spdx_2.2/manifest.spdx.json`) where supported.
3. Built-in zero-dependency **ZIP extraction** (`src/sbom/zip.ts` using `node:zlib` with zip-bomb and path-traversal guards) to unpack `manifest.spdx.json`, `*.spdx.json`, `*.cdx.json`, and `*.sarif` from both `_manifest` and `CodeAnalysisLogs` build artifacts.

### GitHub Advanced Security for Azure DevOps (GHAzDO) Alerts API

For every synced repository, Ironbark queries the official GHAzDO Alerts endpoint:

```http
GET https://advsec.dev.azure.com/{org}/{project}/_apis/alert/repositories/{repo}/alerts?criteria.states=active&top=100&api-version=7.2-preview.1
```

- Follows `x-ms-continuationtoken` pagination.
- Maps `alertType`:
  - `dependency` -> `defenderPosture.dependabotAlerts`
  - `code` -> `defenderPosture.codeScanningAlerts`
  - `secret` -> `defenderPosture.secretScanningAlerts` (**counts only** — secret payloads are never persisted)
- Sets `defenderPosture.ghazdoEnabled = true` when GHAzDO responds (and gracefully skips repos where GHAzDO is unlicensed or disabled).

---

## 2. Microsoft Defender for Cloud — DevOps Security & Containers (`defender-devops` Connector)

### Required Entra ID Permissions

Grant your App Registration **Reader** and **Security Reader** (`fb1c8493-542b-48c0-9d57-325c048c8209`) across target subscriptions (`AZURE_SUBSCRIPTION_ID` or comma-separated `AZURE_SUBSCRIPTION_IDS`).

### What `sync defender-devops` Queries

1. **ARM Security Connectors & DevOps Inventory (`api-version=2024-03-01-preview` & `2024-04-01`)**
   - Lists `Microsoft.Security/securityConnectors` per subscription.
   - For GitHub and Azure DevOps connectors, enumerates onboarded `devops/default/gitHubOwners`, `gitHubOwners/{owner}/repos`, and `devops/default/azureDevOpsOrgs` (`api-version=2024-04-01`) and flags matching estate repositories with `defenderPosture.connectorConfigured = true` and `devopsConnectorName`.
2. **Azure Resource Graph (`Microsoft.ResourceGraph/resources?api-version=2022-10-01`) with `$skipToken` Pagination**
   - Queries `securityresources | where type == 'microsoft.security/assessments/subassessments'` (filtering unhealthy findings and paginating via `options.$skipToken` up to 10 pages / 10,000 rows).
   - **DevOps Findings** (resource IDs under `githubOwners/.../repos/...` or `azureDevOpsOrgs/.../projects/.../repos/...`): tallies Code, IaC (`Infrastructure as Code`), Dependency, and Secret (counts only) findings into `RepositoryRecord.defenderPosture`.
   - **Container Registry (ACR), AKS & Cloud Workload Vulnerabilities**: extracts `properties.additionalData.cve[]`, `imageDigest`, `repositoryName`, `softwareName`, `softwareVersion`, and real `properties.status.severity`; classifies `source` (`acr`, `aks`, `app-service`, or `defender-cloud`); links to matching estate repositories (`linkedRepoId`); and ingests CVE findings so blast radius and risk scores reflect real cloud exposure.

---

## 3. Microsoft Security DevOps (`MSDO`) & SARIF v2.1.0

### Inbound MSDO SARIF Parsing (`POST /v1/sboms` & Azure DevOps `CodeAnalysisLogs`)

`parseMsdoSarif()` ingests SARIF v2.1.0 output from `MicrosoftSecurityDevOps@1` (Azure Pipelines) and `microsoft/security-devops-action@v1` (GitHub Actions):
- Extracts tool summaries (`Trivy`, `BinSkim`, `Terrascan`, `Checkov`, `TemplateAnalyzer`, `ESLint`, `Bandit`, `CredScan`, etc.) and CVE IDs.
- Counts **IaC misconfigurations** (`Terrascan`, `Checkov`, `TemplateAnalyzer`, `ARM-TTK`, `Bicep`, `KICS`, `tfsec`, and `AC_*`/`CKV_*`/`AVD-*` rule IDs) into `defenderPosture.iacMisconfigurations`.
- **Secret Handling Policy**: For `CredScan`, `Gitleaks`, `TruffleHog`, or secret-scanner rules, Ironbark records `secretFindingsCount` **only** and discards message snippets before persistence.

### Outbound Ironbark SARIF v2.1.0 (`--format sarif`, `/v1/repositories/.../sarif`, `/v1/sboms/{id}/sarif`)

Ironbark emits GitHub Code Scanning & Azure DevOps SARIF SAST Scans Tab compliant SARIF v2.1.0 including:
- `runs[].automationDetails.id` (`ironbark-sbom/<artifact>`) for clean category deduplication
- `rules[].properties['security-severity']`, `precision: 'high'`, and `problem.severity`
- Rich `rules[].help.markdown` detailing CVSS, EPSS, CISA KEV, MSRC Exploitability, Microsoft KB articles, consensus status, and exact package upgrade target
- Deterministic `partialFingerprints.primaryLocationLineHash` so alert tracking stays stable across PRs
- `invocations[0].executionSuccessful` reflecting scan completeness (`false` with a warning notification when an upstream database was unreachable)

---

## 4. GitHub Dependency Graph & GHAS (`github` Connector)

- Supports zero-key public repo SBOM sync (`ironbark sync github --repo owner/name`) and fine-grained PAT (`GITHUB_TOKEN` or `--use-gh-auth`) for private repos & GHAS alerts.
- Follows RFC-5988 `Link: <...>; rel="next"` pagination (strictly validated against `https://api.github.com`) across org repos (`syncGitHubOrg`) and open alert counts (`dependabot/alerts`, `code-scanning/alerts`, `secret-scanning/alerts`).
- Unwraps GitHub's `{ "sbom": { "spdxVersion": "SPDX-2.3", ... } }` response envelope automatically.

---

## 5. CI/CD Gating & Pipeline Templates

Use Ironbark as a deterministic DevSecOps security gate in Azure Pipelines ([`../examples/azure-pipelines/azure-pipelines-sbom.yml`](../examples/azure-pipelines/azure-pipelines-sbom.yml)) and GitHub Actions ([`../examples/github-actions/ironbark-sbom-scan.yml`](../examples/github-actions/ironbark-sbom-scan.yml)):

| Exit Code | Meaning | Pipeline Action |
| --- | --- | --- |
| `0` | Scan complete and no `--fail-on` / `--fail-on-kev` threshold breached | Pass build & upload SARIF |
| `2` | Confirmed vulnerability threshold or CISA KEV breach | Fail PR / block deployment |
| `3` | Incomplete scan evidence (upstream provider outage, unrated advisory, or missing KEV catalog) | Fail closed; active snapshot preserved on `--ingest` |

```sh
# Example CI gate: fail on High/Critical or any CISA KEV, emit SARIF v2.1.0
npx --yes ironbark scan _manifest/spdx_2.2/manifest.spdx.json \
  --live \
  --format sarif \
  --fail-on high \
  --fail-on-kev \
  > ironbark.sarif
```
