import { useState } from 'react';
import apiCliMcpMd from '../../../docs/api-cli-mcp.md?raw';
import architectureMd from '../../../docs/architecture.md?raw';
import connectorsAndCiMd from '../../../docs/connectors-and-ci.md?raw';
import devopsSecurityMd from '../../../docs/devops-security.md?raw';
import sentinelMd from '../../../docs/sentinel.md?raw';
import { MarkdownDoc, useNavigate } from '../ui';

const DOC_SECTIONS = [
  { id: 'architecture.md', label: 'Architecture & Risk Scoring', markdown: architectureMd },
  { id: 'api-cli-mcp.md', label: 'REST API, CLI & MCP', markdown: apiCliMcpMd },
  { id: 'sentinel.md', label: 'Microsoft Sentinel SIEM & SOAR', markdown: sentinelMd },
  { id: 'devops-security.md', label: 'Azure DevOps & Defender for DevOps', markdown: devopsSecurityMd },
  { id: 'connectors-and-ci.md', label: 'Connectors & CI/CD', markdown: connectorsAndCiMd },
] as const;

export function DocsPage() {
  const navigate = useNavigate();
  const [activeId, setActiveId] = useState<string>(DOC_SECTIONS[0].id);
  const current = DOC_SECTIONS.find((s) => s.id === activeId) ?? DOC_SECTIONS[0];

  const handleDocLink = (href: string) => {
    const file = href.split('/').pop()?.split('#')[0] ?? '';
    if (file === 'getting-started.md') {
      navigate('/getting-started');
      return;
    }
    if (DOC_SECTIONS.some((s) => s.id === file)) {
      setActiveId(file);
      window.scrollTo({ top: 0 });
    }
  };

  return (
    <div>
      <section className="ib-page-head">
        <div className="ib-kicker">Architecture, Schemas, Risk Model, REST, CLI &amp; MCP</div>
        <h1>Ironbark Technical Documentation</h1>
        <p>
          Complete reference for Ironbark&apos;s Microsoft &amp; GitHub SBOM ingestion pipeline, 10-database CVE
          correlation engine, heuristic risk scoring, Markdown API twins, and MCP tooling.
        </p>
        <div className="ib-form-row" style={{ marginTop: 14, marginBottom: 0 }}>
          <button type="button" className="primary" onClick={() => navigate('/getting-started')}>
            Open Getting Started Guide →
          </button>
          <a className="ib-btn" href="/v1/openapi.json" target="_blank" rel="noreferrer">OpenAPI 3.1 JSON</a>
          <a className="ib-btn" href="/v1/tools" target="_blank" rel="noreferrer">/v1/tools JSON Schema</a>
          <a className="ib-btn" href="/llms.txt" target="_blank" rel="noreferrer">/llms.txt</a>
        </div>
      </section>

      <div className="ib-docs-layout">
        <aside className="ib-docs-toc" aria-label="Documentation sections">
          <div className="ib-kicker">Guides</div>
          <nav>
            {DOC_SECTIONS.map((doc) => (
              <a
                key={doc.id}
                href={`#${doc.id}`}
                className={doc.id === current.id ? 'active' : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  setActiveId(doc.id);
                  window.scrollTo({ top: 0 });
                }}
              >
                {doc.label}
              </a>
            ))}
          </nav>
        </aside>

        <div className="ib-docs-content">
          <MarkdownDoc markdown={current.markdown} onDocLink={handleDocLink} />
        </div>
      </div>
    </div>
  );
}
