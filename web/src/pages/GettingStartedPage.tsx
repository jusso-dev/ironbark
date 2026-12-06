import { useState, type ReactNode } from 'react';
import azurePipelinesYaml from '../../../examples/azure-pipelines/azure-pipelines-sbom.yml?raw';
import githubActionsYaml from '../../../examples/github-actions/ironbark-sbom-scan.yml?raw';
import { CopyCode, useNavigate } from '../ui';

interface TabSpec {
  id: string;
  title: string;
  label: string;
  code: string;
}

function StepTabs({ tabs }: { tabs: TabSpec[] }) {
  const [activeId, setActiveId] = useState(tabs[0]!.id);
  const current = tabs.find((t) => t.id === activeId) ?? tabs[0]!;
  return (
    <>
      {tabs.length > 1 && (
        <div className="ib-tabs">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              className={t.id === current.id ? 'ib-tab active' : 'ib-tab'}
              onClick={() => setActiveId(t.id)}
            >
              {t.title}
            </button>
          ))}
        </div>
      )}
      <CopyCode label={current.label} code={current.code} />
    </>
  );
}

const STEPS: Array<{ num: string; title: string; subtitle: ReactNode; tabs: TabSpec[] }> = [
  {
    num: '01',
    title: 'Start Ironbark Locally or in Docker',
    subtitle: (
      <>
        Requires Node.js &ge; 22.5 (uses built-in <code>node:sqlite</code> + FTS5) and pnpm.
      </>
    ),
    tabs: [
      {
        id: 'local',
        title: 'Node.js + pnpm',
        label: 'shell · local quickstart',
        code: `git clone https://github.com/jusso-dev/ironbark.git
cd ironbark
pnpm install
pnpm run build
export IRONBARK_ADMIN_TOKEN="$(openssl rand -hex 32)"
pnpm start

# Optional: start with a clean empty database (skip synthetic demo data)
node --no-warnings dist/server/cli.js serve --no-seed --port 8788`,
      },
      {
        id: 'docker',
        title: 'Docker Compose',
        label: 'shell · docker compose',
        code: `cp .env.example .env
# Set IRONBARK_ADMIN_TOKEN in .env before starting
docker compose up --build -d
# UI, REST API & MCP now listening on http://127.0.0.1:8788`,
      },
    ],
  },
  {
    num: '02',
    title: 'Scan Your First SBOM or .NET Lockfile',
    subtitle: 'Auto-detects SPDX 2.2/2.3, GitHub Dependency Graph, CycloneDX 1.4–1.6, NuGet, and polyglot lockfiles.',
    tabs: [
      {
        id: 'ms-sbom',
        title: 'Microsoft sbom-tool',
        label: 'cli · Microsoft sbom-tool SPDX 2.2',
        code: `# Correlate the bundled .NET 8 SPDX 2.2 sample live across 10 databases
node ./bin/ironbark.mjs scan examples/sboms/contoso-dotnet8-ms-sbom.spdx.json --live --format md

# Generate SARIF v2.1.0 for GitHub Security or Defender for DevOps
node ./bin/ironbark.mjs scan _manifest/spdx_2.2/manifest.spdx.json --live --format sarif > ironbark.sarif

# Evaluate and ingest into your local estate database
node ./bin/ironbark.mjs scan _manifest/spdx_2.2/manifest.spdx.json --live --ingest --repo my-org/payments-api`,
      },
      {
        id: 'dotnet',
        title: '.NET / NuGet',
        label: 'cli / rest · .NET packages.lock.json, .csproj & Directory.Packages.props',
        code: `# Scan NuGet lockfiles or project files directly
node ./bin/ironbark.mjs scan ./src/MyService/packages.lock.json --live --format md
node ./bin/ironbark.mjs scan ./Directory.Packages.props --live --format sarif

# Quick HTTP check for individual NuGet / npm packages
curl -H "Authorization: Bearer $IRONBARK_ADMIN_TOKEN" \\
  "http://127.0.0.1:8788/v1/stack.md?p=nuget/System.Text.Json@8.0.4,nuget/Newtonsoft.Json@12.0.3&live=true"`,
      },
      {
        id: 'gha',
        title: 'GitHub Actions',
        label: '.github/workflows/ironbark-sbom-scan.yml',
        code: githubActionsYaml.trim(),
      },
      {
        id: 'azdo',
        title: 'Azure Pipelines',
        label: 'azure-pipelines.yml',
        code: azurePipelinesYaml.trim(),
      },
    ],
  },
  {
    num: '03',
    title: 'Sync Live Public Intelligence (Zero Keys Required)',
    subtitle: 'MSRC, cve.now, pwn.watch, SecurityContext, OSV.dev, GHSA, NVD, MITRE CVE, CISA KEV, and FIRST EPSS all work out of the box.',
    tabs: [
      {
        id: 'feeds',
        title: 'Public Feeds',
        label: 'cli · live CVE lookup & public feed sync',
        code: `# Correlate a single CVE live across all 10 intelligence databases
node ./bin/ironbark.mjs cve CVE-2024-43485 --live --format md

# Sync breaking incidents, early warnings, CISA KEV, and MSRC Patch Tuesday releases
node ./bin/ironbark.mjs sync pwnwatch
node ./bin/ironbark.mjs sync cvenow
node ./bin/ironbark.mjs sync kev
node ./bin/ironbark.mjs sync msrc`,
      },
    ],
  },
  {
    num: '04',
    title: 'Connect GitHub, Microsoft Defender & Azure DevOps',
    subtitle: (
      <>
        Optional credentials in <code>.env</code> unlock private repositories, Defender ARM/Resource Graph, and MDVM endpoint inventories.
      </>
    ),
    tabs: [
      {
        id: 'github',
        title: 'GitHub GHAS',
        label: 'GitHub PAT scopes: Contents (Read), Dependabot/Code/Secret Scanning alerts (Read)',
        code: `# Public repos require no token:
node ./bin/ironbark.mjs sync github --repo facebook/react

# Private repos & GHAS alert counts:
export GITHUB_TOKEN=github_pat_...
node ./bin/ironbark.mjs sync github --org contoso-cloud`,
      },
      {
        id: 'defender-cloud',
        title: 'Defender for Cloud',
        label: 'Entra ID App Registration · RBAC role: Security Reader on Subscription',
        code: `AZURE_TENANT_ID=00000000-0000-0000-0000-000000000000
AZURE_CLIENT_ID=00000000-0000-0000-0000-000000000000
AZURE_CLIENT_SECRET=your-client-secret
AZURE_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000000

# Sync ARM securityConnectors & Azure Resource Graph subassessments
node ./bin/ironbark.mjs sync defender-devops`,
      },
      {
        id: 'defender-xdr',
        title: 'Defender XDR / MDVM',
        label: 'WindowsDefenderATP Application Permissions: Machine.Read.All, Software.Read.All, Vulnerability.Read.All',
        code: `DEFENDER_TENANT_ID=00000000-0000-0000-0000-000000000000
DEFENDER_CLIENT_ID=00000000-0000-0000-0000-000000000000
DEFENDER_CLIENT_SECRET=your-client-secret

# Pull /api/machines & /api/vulnerabilities/machinesVulnerabilities into runtime SBOMs
node ./bin/ironbark.mjs sync defender-xdr`,
      },
      {
        id: 'azdo',
        title: 'Azure DevOps & GHAzDO',
        label: 'Entra ID OAuth (499b84ac-1321-427f-aa17-267ca6975798/.default) OR PAT: Code (Read), Build (Read), Advanced Security (Read)',
        code: `AZDO_ORG_URL=https://dev.azure.com/contoso-secops
AZDO_PROJECT=Identity
# Preferred: Entra ID Service Principal (or set AZDO_PAT)
AZDO_TENANT_ID=00000000-0000-0000-0000-000000000000
AZDO_CLIENT_ID=00000000-0000-0000-0000-000000000000
AZDO_CLIENT_SECRET=your-client-secret

# Pulls repos, GHAzDO alerts (advsec.dev.azure.com), _manifest ZIP SBOMs & CodeAnalysisLogs SARIF
node ./bin/ironbark.mjs sync azure-devops`,
      },
      {
        id: 'sentinel',
        title: 'Microsoft Sentinel',
        label: 'Roles: Microsoft Sentinel Contributor, Monitoring Metrics Publisher (DCR), Log Analytics Reader',
        code: `SENTINEL_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000000
SENTINEL_RESOURCE_GROUP=rg-secops-sentinel
SENTINEL_WORKSPACE_NAME=law-secops-prod
SENTINEL_WORKSPACE_ID=00000000-0000-0000-0000-000000000000
SENTINEL_DCE_ENDPOINT=https://dce-ironbark.eastus-1.ingest.monitor.azure.com
SENTINEL_DCR_IMMUTABLE_ID=dcr-0123456789abcdef0123456789abcdef

# Pull Sentinel incidents & KQL alerts, or push DCR Logs / Watchlist / STIX 2.1 TI
node ./bin/ironbark.mjs sync sentinel
node ./bin/ironbark.mjs sentinel push --target all`,
      },
    ],
  },
  {
    num: '05',
    title: 'Connect AI Coding & SecOps Agents via MCP',
    subtitle: (
      <>
        Exposes 8 tools: <code>get_security_context</code>, <code>search_security_context</code>, <code>analyze_sbom</code>,{' '}
        <code>correlate_cve</code>, <code>list_live_incidents</code>, <code>estate_blast_radius</code>, <code>sync_connector</code>, and{' '}
        <code>sentinel_export</code>.
      </>
    ),
    tabs: [
      {
        id: 'http',
        title: 'Streamable HTTP (/mcp)',
        label: 'mcp.json · Claude Code, Cursor, VS Code, T3 Code',
        code: `{
  "mcpServers": {
    "ironbark": {
      "url": "http://127.0.0.1:8788/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_IRONBARK_ADMIN_TOKEN"
      }
    }
  }
}`,
      },
      {
        id: 'stdio',
        title: 'Stdio (ironbark mcp)',
        label: 'claude_desktop_config.json · Local Stdio Transport',
        code: `{
  "mcpServers": {
    "ironbark": {
      "command": "node",
      "args": ["--no-warnings", "/path/to/ironbark/bin/ironbark.mjs", "mcp"]
    }
  }
}`,
      },
    ],
  },
];

export function GettingStartedPage() {
  const navigate = useNavigate();

  return (
    <div>
      <section className="ib-page-head">
        <div className="ib-kicker">Quickstart &amp; Onboarding Walkthrough</div>
        <h1>Getting Started with Ironbark</h1>
        <p>
          Go from a clean clone to scanning Microsoft <code>sbom-tool</code> manifests, GitHub Dependency Graph
          SBOMs, <code>.NET</code> lockfiles, and Defender endpoints across 10 CVE and live-incident databases in
          under five minutes.
        </p>
        <div className="ib-form-row" style={{ marginTop: 14, marginBottom: 0 }}>
          <button type="button" className="primary" onClick={() => navigate('/stack')}>
            Scan an SBOM Now →
          </button>
          <button type="button" onClick={() => navigate('/docs')}>
            Read Full Technical Docs
          </button>
          <a className="ib-btn" href="/v1/getting-started.md" target="_blank" rel="noreferrer">
            View as Markdown (.md)
          </a>
        </div>
      </section>

      <section className="ib-section" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
        {STEPS.map((step) => (
          <article className="ib-step-card" key={step.num}>
            <div className="ib-step-head">
              <span className="ib-step-num">{step.num}</span>
              <div>
                <h2>{step.title}</h2>
                <p className="ib-step-sub">{step.subtitle}</p>
              </div>
            </div>
            <StepTabs tabs={step.tabs} />
            {step.num === '03' && (
              <div className="ib-form-row" style={{ marginTop: 12, marginBottom: 0 }}>
                <button type="button" onClick={() => navigate('/cve/CVE-2024-43485')}>
                  Inspect CVE-2024-43485 Dossier →
                </button>
                <button type="button" onClick={() => navigate('/incidents')}>
                  View Live Incidents →
                </button>
              </div>
            )}
          </article>
        ))}
      </section>
    </div>
  );
}
