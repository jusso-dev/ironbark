import { useEffect, useState } from 'react';
import { fetchApi } from '../api';
import type { ConnectorStatus } from '../types';

export function ConnectorsPage() {
  const [connectors, setConnectors] = useState<ConnectorStatus[]>([]);
  const [ghRepo, setGhRepo] = useState('facebook/react');
  const [syncMsg, setSyncMsg] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async (signal?: AbortSignal) => {
    try {
      setLoadError(null);
      const res = await fetchApi<{ items: ConnectorStatus[] }>('/v1/connectors', { signal });
      setConnectors(res.items);
    } catch (err) {
      if (!signal?.aborted) {
        setLoadError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, []);

  const syncConnector = async (id: string, body?: Record<string, string>) => {
    setBusyId(id);
    setSyncMsg(null);
    try {
      const res = await fetchApi<{ message: string }>(`/v1/connectors/${id}/sync`, {
        method: 'POST',
        body: JSON.stringify(body ?? {}),
      });
      setSyncMsg(`${id}: ${res.message}`);
      await load();
    } catch (err) {
      setSyncMsg(`${id} error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyId(null);
    }
  };

  const pushSentinel = async (target: 'all' | 'logs' | 'watchlist' | 'ti') => {
    setBusyId(`sentinel-push-${target}`);
    setSyncMsg(null);
    try {
      const res = await fetchApi<{ message: string }>('/v1/sentinel/push', {
        method: 'POST',
        body: JSON.stringify({ target }),
      });
      setSyncMsg(`sentinel push (${target}): ${res.message}`);
    } catch (err) {
      setSyncMsg(`sentinel push (${target}) error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <section className="ib-page-head">
        <div className="ib-kicker">Microsoft Sentinel, Defender, GitHub, Azure DevOps &amp; Live Threat Feeds</div>
        <h1>Connectors, Sentinel &amp; CI Integration</h1>
        <p>
          Sync live unauthenticated feeds immediately (<code>pwn.watch</code>, <code>cve.now</code>,{' '}
          <code>CISA KEV</code>, <code>Microsoft MSRC</code>, and public GitHub dependency graphs), or configure
          Entra ID service principals for Microsoft Sentinel, Defender for Cloud DevOps, Defender XDR, and Azure DevOps (GHAzDO).
        </p>
      </section>

      {loadError && (
        <div className="ib-demo-banner" style={{ borderLeftColor: 'var(--crit)' }}>
          Failed to load connectors: {loadError}
        </div>
      )}
      {syncMsg && <div className="ib-callout">{syncMsg}</div>}

      <section className="ib-section">
        <form
          className="ib-form-row"
          onSubmit={(e) => {
            e.preventDefault();
            if (ghRepo.trim() && busyId !== 'github') {
              void syncConnector('github', { target: ghRepo.trim() });
            }
          }}
        >
          <input
            type="text"
            value={ghRepo}
            onChange={(e) => setGhRepo(e.target.value)}
            placeholder="owner/repo (e.g. facebook/react)"
            style={{ minWidth: 260 }}
          />
          <button type="submit" className="primary" disabled={busyId === 'github' || !ghRepo.trim()}>
            {busyId === 'github' ? 'Syncing GitHub SBOM…' : 'Sync GitHub Repo SBOM'}
          </button>
        </form>

        <div className="ib-grid-2">
          {connectors.map((c) => (
            <div className="ib-card" key={c.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                <h3 style={{ margin: 0 }}>{c.name}</h3>
                <span className={`pill ${c.configured ? 'ok' : c.requiresAuth ? 'medium' : 'ok'}`}>
                  {c.configured ? 'ready' : c.requiresAuth ? 'env required' : 'open'}
                </span>
              </div>
              <div className="mono" style={{ fontSize: 11.5, color: 'var(--muted)', marginTop: 8 }}>
                Last status: {c.lastStatus} {c.lastRunAt ? `(${c.lastRunAt.slice(0, 19).replace('T', ' ')})` : ''}
              </div>
              {c.lastMessage && <div style={{ fontSize: 12.5, marginTop: 6 }}>{c.lastMessage}</div>}
              {c.requiredEnv.length > 0 && (
                <div className="mono" style={{ fontSize: 11, color: 'var(--muted)', marginTop: 8 }}>
                  Env: {c.requiredEnv.join(', ')}
                </div>
              )}
              <div style={{ marginTop: 12 }}>
                <button
                  type="button"
                  disabled={busyId === c.id}
                  onClick={() => syncConnector(c.id, c.id === 'github' ? { target: ghRepo } : undefined)}
                >
                  {busyId === c.id ? 'Syncing…' : 'Run Sync'}
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="ib-section">
        <div className="ib-card">
          <h3>Microsoft Sentinel Exports &amp; Live Push (DCR Logs · Watchlist · STIX 2.1 · KQL)</h3>
          <p style={{ marginTop: 6, color: 'var(--muted)' }}>
            Export estate-scoped Sentinel artifacts immediately (offline), or push live via Entra ID OAuth2 to Azure Monitor Logs Ingestion API (<code>IronbarkFindings_CL</code>), Sentinel Watchlists (<code>_GetWatchlist</code>), and STIX 2.1 Threat Intelligence.
          </p>
          <div className="ib-form-row" style={{ marginTop: 12, marginBottom: 0, flexWrap: 'wrap' }}>
            <a className="ib-btn" href="/v1/sentinel/kql.md" target="_blank" rel="noreferrer">
              KQL Queries (.md)
            </a>
            <a className="ib-btn" href="/v1/sentinel/watchlist" target="_blank" rel="noreferrer">
              Watchlist CSV
            </a>
            <a className="ib-btn" href="/v1/sentinel/stix" target="_blank" rel="noreferrer">
              STIX 2.1 Bundle
            </a>
            <a className="ib-btn" href="/v1/sentinel/logs" target="_blank" rel="noreferrer">
              DCR Logs JSON
            </a>
            <button
              type="button"
              className="primary"
              disabled={busyId?.startsWith('sentinel-push-') ?? false}
              onClick={() => void pushSentinel('all')}
            >
              {busyId === 'sentinel-push-all' ? 'Pushing to Sentinel…' : 'Push All to Sentinel'}
            </button>
          </div>
        </div>
      </section>

      <section className="ib-section ib-grid-2">
        <div className="ib-card">
          <h3>GitHub Actions + sbom-tool + MSDO + SARIF</h3>
          <pre className="ib-code">{`- uses: microsoft/sbom-tool-action@v1
  with:
    BuildDropPath: '.'
    PackageName: \${{ github.repository }}
    PackageVersion: \${{ github.sha }}

- uses: microsoft/security-devops-action@v1
  with:
    categories: 'code,secrets,IaC,artifacts'

- run: npx --yes ironbark scan _manifest/spdx_2.2/manifest.spdx.json --live --format sarif --fail-on high --fail-on-kev > ironbark.sarif

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ironbark.sarif`}</pre>
        </div>

        <div className="ib-card">
          <h3>Azure DevOps (ManifestGeneratorTask@0 + MSDO)</h3>
          <pre className="ib-code">{`- task: ManifestGeneratorTask@0
  inputs:
    BuildDropPath: '$(Build.ArtifactStagingDirectory)'

- publish: '$(Build.ArtifactStagingDirectory)/_manifest'
  artifact: _manifest

- task: MicrosoftSecurityDevOps@1

- script: |
    npx --yes ironbark scan "$(Build.ArtifactStagingDirectory)/_manifest/spdx_2.2/manifest.spdx.json" --live --format sarif --fail-on high --fail-on-kev > "$(Build.ArtifactStagingDirectory)/ironbark.sarif"`}</pre>
        </div>
      </section>
    </div>
  );
}
