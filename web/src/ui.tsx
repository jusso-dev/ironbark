import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type AnchorHTMLAttributes,
  type ReactNode,
} from 'react';
import { encodePackagePath, fetchApi } from './api';
import type { StackPackageResult } from './types';

export const NavContext = createContext<(path: string) => void>(() => {});

export function useNavigate() {
  return useContext(NavContext);
}

export function Link({
  to,
  onClick,
  children,
  ...rest
}: Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> & { to: string }) {
  const navigate = useNavigate();
  return (
    <a
      href={to}
      onClick={(e) => {
        onClick?.(e);
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        navigate(to);
      }}
      {...rest}
    >
      {children}
    </a>
  );
}

export function useApi<T>(url: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(Boolean(url));
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  const reload = useCallback(() => setNonce((n) => n + 1), []);

  useEffect(() => {
    if (!url) {
      setData(null);
      setLoading(false);
      setError(null);
      return;
    }
    const ac = new AbortController();
    setLoading(true);
    setError(null);
    void fetchApi<T>(url, { signal: ac.signal })
      .then((res) => {
        if (!ac.signal.aborted) setData(res);
      })
      .catch((err) => {
        if (!ac.signal.aborted) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoading(false);
      });
    return () => ac.abort();
  }, [url, nonce]);

  return { data, loading, error, reload };
}

export function ErrorBanner({ message, top }: { message: string | null; top?: boolean }) {
  if (!message) return null;
  return (
    <div className="ib-demo-banner" style={{ borderLeftColor: 'var(--crit)', marginTop: top ? 24 : undefined }}>
      {message}
    </div>
  );
}

export function ComponentVerdictsTable({
  items,
  columnLabel = 'Package',
}: {
  items: StackPackageResult[];
  columnLabel?: string;
}) {
  return (
    <div className="ib-table-wrap">
      <table className="ib-table">
        <thead>
          <tr>
            <th>{columnLabel}</th>
            <th>Version</th>
            <th>Status</th>
            <th>CVEs</th>
            <th>Fixed Version</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.purl}>
              <td className="mono">
                <Link to={`/packages/${encodePackagePath(item.ecosystem, item.name)}`}>
                  {item.ecosystem}/{item.name}
                </Link>
              </td>
              <td className="mono">{item.version}</td>
              <td>
                <span className={`pill ${item.status === 'affected' ? item.worstSeverity : item.status}`}>
                  {item.status === 'affected' ? item.worstSeverity : item.status}
                </span>
              </td>
              <td className="mono">
                {item.advisories.map((a) => (
                  <span key={a.advisoryId} style={{ marginRight: 8 }}>
                    {a.cveId ? <Link to={`/cve/${encodeURIComponent(a.cveId)}`}>{a.cveId}</Link> : a.advisoryId}
                  </span>
                ))}
              </td>
              <td className="mono">{item.fixedVersion ?? '-'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function CopyCode({ label, code }: { label: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const copy = () => {
    void navigator.clipboard?.writeText(code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    });
  };

  return (
    <div className="ib-code-wrap">
      <div className="ib-code-head">
        <span className="mono">{label}</span>
        <button type="button" className="ib-copy-btn" onClick={copy}>
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="ib-code" style={{ margin: 0, border: 'none', borderRadius: 0 }}>
        {code}
      </pre>
    </div>
  );
}

function slugify(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

function renderInline(text: string, onDocLink?: (target: string) => void): ReactNode[] {
  const nodes: ReactNode[] = [];
  const tokenRe = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)]+)\)/g;
  let last = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > last) nodes.push(text.slice(last, match.index));
    if (match[1] !== undefined) {
      nodes.push(<code key={key++}>{match[1]}</code>);
    } else if (match[2] !== undefined) {
      nodes.push(<strong key={key++}>{match[2]}</strong>);
    } else if (match[3] !== undefined && match[4] !== undefined) {
      const href = match[4];
      const isExternal = /^https?:\/\//i.test(href);
      if (!isExternal && href.endsWith('.md') && onDocLink) {
        nodes.push(
          <a
            key={key++}
            href={`#${href}`}
            onClick={(e) => {
              e.preventDefault();
              onDocLink(href);
            }}
          >
            {match[3]}
          </a>,
        );
      } else if (isExternal) {
        nodes.push(
          <a key={key++} href={href} target="_blank" rel="noreferrer">
            {match[3]}
          </a>,
        );
      } else {
        nodes.push(<code key={key++}>{match[3]}</code>);
      }
    }
    last = match.index + match[0].length;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

export function MarkdownDoc({
  markdown,
  onDocLink,
}: {
  markdown: string;
  onDocLink?: (filename: string) => void;
}) {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;
  let k = 0;

  while (i < lines.length) {
    const line = lines[i]!;
    const trimmed = line.trim();

    if (!trimmed || trimmed === '---') {
      i += 1;
      continue;
    }

    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i]!.trim().startsWith('```')) {
        codeLines.push(lines[i]!);
        i += 1;
      }
      i += 1;
      blocks.push(
        <pre key={k++} className="ib-code" data-lang={lang || undefined}>
          {codeLines.join('\n')}
        </pre>,
      );
      continue;
    }

    const heading = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (heading) {
      const level = heading[1]!.length;
      const text = heading[2]!;
      const id = slugify(text);
      if (level === 1) {
        blocks.push(
          <div key={k++} className="ib-section-head" id={id} style={{ marginTop: 4 }}>
            <h2 style={{ fontSize: 26 }}>{renderInline(text, onDocLink)}</h2>
          </div>,
        );
      } else if (level === 2) {
        blocks.push(
          <div key={k++} className="ib-section-head" id={id} style={{ marginTop: 26 }}>
            <h2>{renderInline(text, onDocLink)}</h2>
          </div>,
        );
      } else {
        blocks.push(
          <h3 key={k++} id={id} style={{ marginTop: 18, marginBottom: 6 }}>
            {renderInline(text, onDocLink)}
          </h3>,
        );
      }
      i += 1;
      continue;
    }

    if (trimmed.startsWith('|') && i + 1 < lines.length && /^\|?\s*[-:]+/.test(lines[i + 1]!.trim())) {
      const splitRow = (row: string) =>
        row
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((cell) => cell.trim());
      const headers = splitRow(trimmed);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i]!.trim().startsWith('|')) {
        rows.push(splitRow(lines[i]!));
        i += 1;
      }
      blocks.push(
        <div key={k++} className="ib-table-wrap" style={{ margin: '12px 0' }}>
          <table className="ib-table">
            <thead>
              <tr>
                {headers.map((h, idx) => (
                  <th key={idx}>{renderInline(h, onDocLink)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, rIdx) => (
                <tr key={rIdx}>
                  {headers.map((_, cIdx) => (
                    <td key={cIdx}>{renderInline(r[cIdx] ?? '', onDocLink)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.trim().startsWith('>')) {
        quoteLines.push(lines[i]!.trim().replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push(
        <div key={k++} className="ib-callout">
          {renderInline(quoteLines.join(' '), onDocLink)}
        </div>,
      );
      continue;
    }

    if (/^[-*]\s+/.test(trimmed) || /^\d+\.\s+/.test(trimmed)) {
      const ordered = /^\d+\.\s+/.test(trimmed);
      const listItems: string[] = [];
      while (i < lines.length && (/^\s*[-*]\s+/.test(lines[i]!) || /^\s*\d+\.\s+/.test(lines[i]!))) {
        listItems.push(lines[i]!.trim().replace(/^([-*]|\d+\.)\s+/, ''));
        i += 1;
      }
      const Tag = ordered ? 'ol' : 'ul';
      blocks.push(
        <Tag key={k++} style={{ paddingLeft: 20, margin: '8px 0 12px' }}>
          {listItems.map((item, idx) => (
            <li key={idx} style={{ marginBottom: 4 }}>
              {renderInline(item, onDocLink)}
            </li>
          ))}
        </Tag>,
      );
      continue;
    }

    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i]!.trim() !== '' &&
      lines[i]!.trim() !== '---' &&
      !/^(#{1,4}\s|```|>|\||[-*]\s|\d+\.\s)/.test(lines[i]!.trim())
    ) {
      paraLines.push(lines[i]!.trim());
      i += 1;
    }
    blocks.push(
      <p key={k++} style={{ margin: '8px 0' }}>
        {renderInline(paraLines.join(' '), onDocLink)}
      </p>,
    );
  }

  return <>{blocks}</>;
}
