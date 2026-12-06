import { useCallback, useEffect, useState } from 'react';
import { encodePackagePath, fetchApi } from './api';
import { ConnectorsPage } from './pages/ConnectorsPage';
import { DocsPage } from './pages/DocsPage';
import { GettingStartedPage } from './pages/GettingStartedPage';
import { OverviewPage } from './pages/OverviewPage';
import { AssetDetailPage, AssetsPage, RepoDetailPage, ReposPage } from './pages/ReposAndAssetsPages';
import { StackPage } from './pages/StackPage';
import {
  CveDetailPage,
  IncidentsPage,
  PackageDetailPage,
  PackagesPage,
  VulnerabilitiesPage,
} from './pages/VulnsAndIncidentsPages';
import type { SearchHit } from './types';
import { Link, NavContext } from './ui';

const NAV_ITEMS: Array<[string, string]> = [
  ['/', 'Overview'],
  ['/getting-started', 'Getting Started'],
  ['/stack', 'Scan SBOM'],
  ['/repos', 'Repositories'],
  ['/vulnerabilities', 'CVEs'],
  ['/incidents', 'Live Incidents'],
  ['/packages', 'Packages'],
  ['/assets', 'Defender Assets'],
  ['/connectors', 'Connectors'],
  ['/docs', 'Docs'],
];

function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function twinPaths(pathname: string): { json: string; md: string } {
  if (pathname === '/' || pathname === '') return { json: '/v1/index', md: '/v1/index.md' };
  if (pathname.startsWith('/getting-started')) return { json: '/v1/getting-started', md: '/v1/getting-started.md' };
  if (pathname.startsWith('/repos')) return { json: '/v1/repositories', md: '/v1/repositories.md' };
  if (pathname.startsWith('/r/')) {
    const rest = pathname.slice(3);
    return { json: `/v1/repositories/${rest}`, md: `/v1/repositories/${rest}.md` };
  }
  if (pathname.startsWith('/vulnerabilities')) return { json: '/v1/cves', md: '/v1/cves.md' };
  if (pathname.startsWith('/cve/')) {
    const id = pathname.slice(5);
    return { json: `/v1/cves/${id}`, md: `/v1/cves/${id}.md` };
  }
  if (pathname.startsWith('/incidents')) return { json: '/v1/incidents', md: '/v1/incidents.md' };
  if (pathname === '/packages') return { json: '/v1/packages', md: '/v1/packages.md' };
  if (pathname.startsWith('/packages/') || pathname.startsWith('/assets/')) {
    return { json: `/v1${pathname}`, md: `/v1${pathname}.md` };
  }
  if (pathname.startsWith('/assets')) return { json: '/v1/assets', md: '/v1/assets.md' };
  if (pathname.startsWith('/stack')) return { json: '/v1/stack', md: '/v1/stack.md' };
  if (pathname.startsWith('/connectors')) return { json: '/v1/connectors', md: '/v1/guide.md' };
  return { json: '/v1/guide', md: '/v1/guide.md' };
}

function hitHref(entityType: string, entityId: string): string {
  if (entityType === 'cve') return `/cve/${encodeURIComponent(entityId)}`;
  if (entityType === 'repository') {
    const [plat, rest] = entityId.split(':');
    return `/r/${plat}/${rest}`;
  }
  if (entityType === 'package') {
    const [eco, ...rest] = entityId.split('/');
    return eco && rest.length > 0 ? `/packages/${encodePackagePath(eco, rest.join('/'))}` : '/packages';
  }
  if (entityType === 'asset') return `/assets/${encodeURIComponent(entityId)}`;
  return '/incidents';
}

function renderPage(path: string) {
  if (path === '/' || path === '') return <OverviewPage />;
  if (path === '/stack') return <StackPage />;
  if (path === '/repos') return <ReposPage />;
  if (path.startsWith('/r/')) {
    const parts = path.slice(3).split('/').filter(Boolean).map(safeDecode);
    if (parts.length >= 3) {
      return <RepoDetailPage platform={parts[0]!} owner={parts[1]!} name={parts.slice(2).join('/')} />;
    }
  }
  if (path === '/vulnerabilities') return <VulnerabilitiesPage />;
  if (path.startsWith('/cve/')) return <CveDetailPage cveId={safeDecode(path.slice(5))} />;
  if (path === '/incidents') return <IncidentsPage />;
  if (path === '/packages') return <PackagesPage />;
  if (path.startsWith('/packages/')) {
    const parts = path.slice('/packages/'.length).split('/').filter(Boolean).map(safeDecode);
    if (parts.length >= 2) {
      return <PackageDetailPage ecosystem={parts[0]!} name={parts.slice(1).join('/')} />;
    }
  }
  if (path === '/assets') return <AssetsPage />;
  if (path.startsWith('/assets/')) return <AssetDetailPage id={safeDecode(path.slice('/assets/'.length))} />;
  if (path === '/connectors') return <ConnectorsPage />;
  if (path === '/getting-started') return <GettingStartedPage />;
  if (path === '/docs') return <DocsPage />;
  return <OverviewPage />;
}

export function App() {
  const [path, setPath] = useState(() => window.location.pathname || '/');
  const [theme, setTheme] = useState<'light' | 'dark'>(() =>
    document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
  );
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQ, setSearchQ] = useState('');
  const [searchHits, setSearchHits] = useState<SearchHit[]>([]);
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchIndex, setSearchIndex] = useState(0);

  const navigate = useCallback((nextPath: string) => {
    window.history.pushState({}, '', nextPath);
    setPath(nextPath);
    window.scrollTo({ top: 0 });
  }, []);

  useEffect(() => {
    const onPop = () => setPath(window.location.pathname || '/');
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setSearchOpen(false);
      }
    };
    window.addEventListener('popstate', onPop);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('popstate', onPop);
      window.removeEventListener('keydown', onKey);
    };
  }, []);

  useEffect(() => {
    if (!searchOpen || !searchQ.trim()) {
      setSearchHits([]);
      setSearchLoading(false);
      setSearchIndex(0);
      return;
    }
    const ac = new AbortController();
    setSearchLoading(true);
    const timer = setTimeout(() => {
      void fetchApi<{ items: SearchHit[] }>(`/v1/search?q=${encodeURIComponent(searchQ)}`, { signal: ac.signal })
        .then((r) => {
          setSearchHits(r.items);
          setSearchIndex(0);
        })
        .catch(() => null)
        .finally(() => {
          if (!ac.signal.aborted) setSearchLoading(false);
        });
    }, 140);
    return () => {
      clearTimeout(timer);
      ac.abort();
    };
  }, [searchOpen, searchQ]);

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    document.documentElement.dataset.theme = next;
    document.documentElement.style.colorScheme = next;
    localStorage.setItem('ironbark.theme', next);
  };

  const twins = twinPaths(path);

  return (
    <NavContext.Provider value={navigate}>
      <header className="ib-header">
        <div className="ib-header-inner">
          <Link className="ib-brand" to="/">
            <img src="/favicon.svg" width={26} height={26} alt="" aria-hidden="true" />
            <span>Ironbark</span>
          </Link>

          <nav className="ib-nav" aria-label="Primary navigation">
            {NAV_ITEMS.map(([href, label]) => {
              const active = href === '/' ? path === '/' : path.startsWith(href);
              return (
                <Link key={href} to={href} className={active ? 'active' : ''}>
                  {label}
                </Link>
              );
            })}
          </nav>

          <div className="ib-actions">
            <button type="button" onClick={() => setSearchOpen(true)}>
              Search <span className="mono" style={{ opacity: 0.7 }}>⌘K</span>
            </button>
            <button type="button" onClick={toggleTheme}>
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>
          </div>
        </div>

        <div className="ib-subbar">
          <span>
            10 Sources: MSRC · cve.now · pwn.watch · SecurityContext · OSV · GHSA · NVD · MITRE SSVC · CISA KEV · EPSS
          </span>
          <div className="ib-twins">
            <span>API Twins:</span>
            <a href={twins.md} target="_blank" rel="noreferrer">.md</a>
            <a href={twins.json} target="_blank" rel="noreferrer">.json</a>
            <a href="/llms.txt" target="_blank" rel="noreferrer">llms.txt</a>
            <a href="/v1/feed" target="_blank" rel="noreferrer">feed</a>
          </div>
        </div>
      </header>

      <main className="ib-wrap">{renderPage(path)}</main>

      {searchOpen && (
        <div
          className="ib-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Search estate"
          onClick={() => setSearchOpen(false)}
        >
          <div className="ib-modal" onClick={(e) => e.stopPropagation()}>
            <input
              type="search"
              autoFocus
              value={searchQ}
              onChange={(e) => setSearchQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowDown' && searchHits.length > 0) {
                  e.preventDefault();
                  setSearchIndex((i) => (i + 1) % searchHits.length);
                } else if (e.key === 'ArrowUp' && searchHits.length > 0) {
                  e.preventDefault();
                  setSearchIndex((i) => (i - 1 + searchHits.length) % searchHits.length);
                } else if (e.key === 'Enter' && searchHits[searchIndex]) {
                  e.preventDefault();
                  const hit = searchHits[searchIndex]!;
                  setSearchOpen(false);
                  navigate(hitHref(hit.entityType, hit.entityId));
                }
              }}
              placeholder="Search CVEs (CVE-2024-43485), KBs (KB5044281), packages (@azure/identity), repos, Defender assets…"
            />
            {searchLoading && (
              <div style={{ padding: '10px 4px', fontSize: 12.5, color: 'var(--muted)' }}>Searching…</div>
            )}
            {!searchLoading && searchQ.trim() && searchHits.length === 0 && (
              <div style={{ padding: '10px 4px', fontSize: 12.5, color: 'var(--muted)' }}>
                No matching CVEs, packages, repositories, assets, or incidents.
              </div>
            )}
            <ul className="ib-search-list">
              {searchHits.map((h, idx) => {
                const href = hitHref(h.entityType, h.entityId);
                return (
                  <li key={`${h.entityType}:${h.entityId}`}>
                    <Link
                      to={href}
                      style={idx === searchIndex ? { background: 'var(--surface-2)', outline: '1px solid var(--line)' } : undefined}
                      onMouseEnter={() => setSearchIndex(idx)}
                      onClick={() => setSearchOpen(false)}
                    >
                      <span>
                        <strong>{h.title}</strong>
                        <div style={{ fontSize: 12, color: 'var(--muted)' }}>{h.subtitle}</div>
                      </span>
                      <span className="pill">{h.entityType}</span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        </div>
      )}
    </NavContext.Provider>
  );
}
