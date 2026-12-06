# Ironbark Documentation

Welcome to the documentation for **Ironbark** — a local-first Microsoft Sentinel, Microsoft Defender, Azure DevOps, and GitHub Security SBOM intelligence platform.

## Guides

| Document | Description |
| --- | --- |
| [Getting Started](getting-started.md) | 60-second local/Docker setup, first SBOM scan, Entra ID, Sentinel & DevOps credentials, and MCP client config |
| [Architecture & Risk Scoring](architecture.md) | System topology, 10-database correlation model, alias deduplication, consensus detection, and Risk Score formula |
| [Microsoft Sentinel Integration](sentinel.md) | Bidirectional SIEM integration: Logs Ingestion API (DCR/DCE), Watchlists, STIX 2.1 TI Upload, Incidents & KQL Query API, Analytic Rules, Hunting Pack, and SOAR Playbook |
| [Azure DevOps, GHAS & Defender for DevOps](devops-security.md) | Entra ID OAuth (`499b84ac-...`), GHAzDO (`advsec.dev.azure.com`), `_manifest` ZIP extraction, Defender for Cloud ARM/ARG (`$skipToken`), MSDO SARIF, and CI/CD gates |
| [Connectors & CI/CD Integration](connectors-and-ci.md) | Summary table of all 9 connectors, secret handling policy, and GitHub Actions / Azure Pipelines workflows |
| [REST API, Markdown Twins, CLI & MCP](api-cli-mcp.md) | Complete HTTP routes, `.md` twin convention, Sentinel exports, RSS/Atom/JSON feeds, CLI subcommands, and MCP tool schemas |

## Quick Links

- Project disclaimer & independent open-source notice: [`../DISCLAIMER.md`](../DISCLAIMER.md)
- Sample Microsoft `sbom-tool` SPDX 2.2 manifest: [`../examples/sboms/contoso-dotnet8-ms-sbom.spdx.json`](../examples/sboms/contoso-dotnet8-ms-sbom.spdx.json)
- Microsoft Sentinel Content Pack (DCR, Analytic Rules, KQL, Logic App Playbook): [`../examples/sentinel/`](../examples/sentinel/)
- GitHub Actions workflow (`sbom-tool-action` + `security-devops-action` + Sentinel): [`../examples/github-actions/ironbark-sbom-scan.yml`](../examples/github-actions/ironbark-sbom-scan.yml)
- Azure DevOps pipeline (`ManifestGeneratorTask@0` + `MicrosoftSecurityDevOps@1` + Sentinel): [`../examples/azure-pipelines/azure-pipelines-sbom.yml`](../examples/azure-pipelines/azure-pipelines-sbom.yml)
