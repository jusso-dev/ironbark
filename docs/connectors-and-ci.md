# Connectors & CI/CD Integration

Ironbark bridges **build-time DevOps SBOMs** with **runtime Microsoft Defender visibility** and **Microsoft Sentinel SIEM/SOAR operations**, feeding multi-database findings back into developer security tabs via SARIF v2.1.0 and into SOC workflows via DCR Logs and Watchlists.

For exhaustive API-by-API setup, RBAC roles, and schemas, see:
- [Microsoft Sentinel Integration Guide](sentinel.md)
- [Azure DevOps, GHAS & Defender for DevOps Guide](devops-security.md)

---

## Source, SIEM & Threat-Feed Connectors (9 Total)

| Connector ID | Purpose | Auth Required | Notes |
| --- | --- | --- | --- |
| `pwnwatch` | Live security incidents, `patchStatus`, timelines | None | Fetches `https://pwn.watch/incidents.json` |
| `cvenow` | Early warnings (`SZB-*`), exposure, `agentPrompt` | None (`CVENOW_API_KEY` optional) | Fetches `https://cve.now/api/v1/early-warnings` |
| `kev` | CISA Known Exploited Vulnerabilities catalog | None | Updates all stored CVEs + recalculates estate scores |
| `msrc` | Microsoft Security Response Center CVRF updates | None | Tracks monthly Patch Tuesday releases & SUG v2.0 |
| `github` | Repo metadata, `/dependency-graph/sbom`, GHAS counts (paginated) | Optional for public; PAT for private | Follows `Link: rel="next"` headers; gracefully logs `dependency_graph_disabled` on HTTP 404 |
| `defender-devops` | Defender for Cloud ARG subassessments | Entra Service Principal (`Security Reader`) | Paginates ARG via `$skipToken`, maps ACR/AKS CVEs & DevOps Code/IaC/Secret posture |
| `defender-xdr` | Defender XDR / MDVM machine software & CVEs | Entra Service Principal (`WindowsDefenderATP`) | Paginates `@odata.nextLink` and synthesizes `defender-mdvm` SBOMs per endpoint |
| `azure-devops` | Azure Repos & GHAzDO (`advsec.dev.azure.com`) | Entra ID OAuth (`499b84ac-.../.default`) or PAT | Supports multi-project discovery and `x-ms-continuationtoken`; push build SBOMs/SARIF via `POST /v1/sboms` |
| `sentinel` | Microsoft Sentinel Incidents (`2024-09-01`) & Log Analytics KQL `SecurityAlert` CVE correlation | Entra Service Principal (`Sentinel Reader` / `Log Analytics Reader`) | Pairs with `POST /v1/sentinel/push` (DCR Logs & Watchlist CSV) |

### Secret Handling Policy

- **GitHub Secret Scanning & GHAzDO Secret Alerts**: Ironbark records open alert **counts only** (`secretScanningAlerts`). It never stores matched tokens or secret values.
- **MSDO SARIF (`CredScan` / `Gitleaks` / `TruffleHog` / secret rules)**: `parseMsdoSarif` detects secret-scanner rules, increments `secretFindingsCount`, counts IaC misconfigurations separately (`iacFindingsCount`), and discards message snippets before persistence.

---

## CI/CD Workflows

### GitHub Actions (`microsoft/sbom-tool-action` + `microsoft/security-devops-action` + SARIF + Sentinel)

See [`../examples/github-actions/ironbark-sbom-scan.yml`](../examples/github-actions/ironbark-sbom-scan.yml):

1. Generates an SPDX 2.2 manifest using `microsoft/sbom-tool-action@v1`.
2. Runs `microsoft/security-devops-action@v1` (MSDO) and uploads its SARIF.
3. Runs `ironbark scan _manifest/spdx_2.2/manifest.spdx.json --live --format sarif --fail-on high --fail-on-kev > ironbark.sarif`.
4. Uploads `ironbark.sarif` via `github/codeql-action/upload-sarif@v3` so multi-DB findings (annotated with CVSS `security-severity`, rich `help.markdown`, CISA KEV, `pwn.watch`, and MSRC KB fixes) appear inside **GitHub Security → Code scanning alerts**.
5. Optionally pushes correlated findings on `main` to Microsoft Sentinel via `ironbark sentinel push --target all`.

### Azure DevOps Pipelines (`ManifestGeneratorTask@0` + `MicrosoftSecurityDevOps@1` + Sentinel)

See [`../examples/azure-pipelines/azure-pipelines-sbom.yml`](../examples/azure-pipelines/azure-pipelines-sbom.yml):

1. Restores `.NET 8` dependencies, runs `ManifestGeneratorTask@0`, and publishes the `_manifest` artifact (push SBOMs/SARIF directly to `POST /v1/sboms` or scan inline with `ironbark scan --ingest`).
2. Runs `MicrosoftSecurityDevOps@1` (`msdo`) across `code,secrets,IaC,artifacts`.
3. Scans the generated SPDX 2.2 manifest with Ironbark (`--fail-on high --fail-on-kev`), publishes `ironbark-sbom.sarif` as a `CodeAnalysisLogs` artifact for Defender for Cloud DevOps Security & the Azure DevOps SARIF SAST Scans Tab, and optionally pushes findings to Microsoft Sentinel.
