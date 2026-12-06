interface EcosystemSpec {
  cvenow?: string;
  osv?: string;
  sc?: string;
  lowercase?: boolean;
}

const ECOSYSTEMS: Record<string, EcosystemSpec> = {
  nuget: { cvenow: 'nuget', osv: 'NuGet', sc: 'nuget', lowercase: true },
  npm: { cvenow: 'npm', osv: 'npm', sc: 'npm', lowercase: true },
  pypi: { cvenow: 'pypi', osv: 'PyPI', sc: 'pypi', lowercase: true },
  maven: { cvenow: 'maven', osv: 'Maven', sc: 'maven' },
  golang: { cvenow: 'go', osv: 'Go', sc: 'go' },
  cargo: { cvenow: 'crates.io', osv: 'crates.io', sc: 'cargo', lowercase: true },
  deb: { osv: 'Debian', lowercase: true },
  rpm: { osv: 'Red Hat', lowercase: true },
  apk: { osv: 'Alpine', lowercase: true },
  oci: {},
  windows: { lowercase: true },
  packagist: { cvenow: 'packagist', osv: 'Packagist', sc: 'packagist', lowercase: true },
  rubygems: { cvenow: 'rubygems', osv: 'RubyGems', sc: 'rubygems', lowercase: true },
  hex: { cvenow: 'hex', osv: 'Hex', lowercase: true },
  github: {},
};

const ECOSYSTEM_ALIASES: Record<string, string> = {
  dotnet: 'nuget',
  node: 'npm',
  nodejs: 'npm',
  pip: 'pypi',
  python: 'pypi',
  java: 'maven',
  go: 'golang',
  'crates.io': 'cargo',
  crates: 'cargo',
  rust: 'cargo',
  debian: 'deb',
  ubuntu: 'deb',
  dpkg: 'deb',
  rhel: 'rpm',
  alpine: 'apk',
  docker: 'oci',
  msrc: 'windows',
  composer: 'packagist',
  php: 'packagist',
  gem: 'rubygems',
  ruby: 'rubygems',
  elixir: 'hex',
};

export interface ParsedPurl {
  purl: string;
  ecosystem: string;
  namespace?: string;
  name: string;
  canonicalName: string;
  version: string;
  qualifiers: Record<string, string>;
}

export function normalizeEcosystem(input: string): string {
  const clean = input.trim().toLowerCase();
  return ECOSYSTEM_ALIASES[clean] ?? clean;
}

export function canonicalizePackageName(ecosystem: string, name: string, namespace?: string): string {
  const eco = normalizeEcosystem(ecosystem);
  let full = name;
  if (namespace) {
    if (eco === 'maven') {
      full = name.startsWith(`${namespace}:`) ? name : `${namespace}:${name}`;
    } else if (!name.startsWith(`${namespace}/`)) {
      full = `${namespace}/${name}`;
    }
  }
  return ECOSYSTEMS[eco]?.lowercase ? full.toLowerCase() : full;
}

export function toCveNowEcosystem(ecosystem: string): string | null {
  return ECOSYSTEMS[normalizeEcosystem(ecosystem)]?.cvenow ?? null;
}

export function toOsvEcosystem(ecosystem: string): string | null {
  return ECOSYSTEMS[normalizeEcosystem(ecosystem)]?.osv ?? null;
}

export function toSecurityContextEcosystem(ecosystem: string): string | null {
  return ECOSYSTEMS[normalizeEcosystem(ecosystem)]?.sc ?? null;
}

function encodePathSegment(seg: string): string {
  return seg.startsWith('@') ? `@${encodeURIComponent(seg.slice(1))}` : encodeURIComponent(seg);
}

export function buildPurl(opts: {
  ecosystem: string;
  namespace?: string;
  name: string;
  version?: string;
}): string {
  const eco = normalizeEcosystem(opts.ecosystem);
  let rawName = opts.name.trim();
  let ns = opts.namespace?.trim();
  if (eco === 'maven') {
    if (ns && rawName.startsWith(`${ns}:`)) {
      rawName = rawName.slice(ns.length + 1);
    } else if (!ns && rawName.includes(':')) {
      const idx = rawName.indexOf(':');
      ns = rawName.slice(0, idx);
      rawName = rawName.slice(idx + 1);
    }
  }
  const ver = opts.version?.trim() ?? '';
  const pathPart = ns
    ? `${encodePathSegment(ns)}/${encodePathSegment(rawName)}`
    : rawName.includes('/')
      ? rawName.split('/').map(encodePathSegment).join('/')
      : encodePathSegment(rawName);
  return `pkg:${eco}/${pathPart}${ver ? `@${encodeURIComponent(ver)}` : ''}`;
}

function safeDecode(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function parsePurl(input: string): ParsedPurl | null {
  const trimmed = input.trim();
  if (!trimmed.startsWith('pkg:')) return null;

  const noSubpath = trimmed.split('#')[0] ?? trimmed;
  const [mainPart, queryPart] = noSubpath.split('?');
  const body = (mainPart ?? '').slice(4);
  const slashIdx = body.indexOf('/');
  if (slashIdx === -1) return null;

  const ecosystem = normalizeEcosystem(body.slice(0, slashIdx));
  const remainder = body.slice(slashIdx + 1);
  if (!remainder) return null;

  const lastAt = remainder.lastIndexOf('@');
  let rawPath = remainder;
  let version = '';
  if (lastAt > 0) {
    rawPath = remainder.slice(0, lastAt);
    const decodedVer = safeDecode(remainder.slice(lastAt + 1));
    if (decodedVer === null) return null;
    version = decodedVer;
  }

  const segments: string[] = [];
  for (const rawSeg of rawPath.split('/').filter(Boolean)) {
    const decoded = safeDecode(rawSeg);
    if (decoded === null) return null;
    segments.push(decoded);
  }
  if (segments.length === 0) return null;

  let namespace: string | undefined;
  let name: string;
  if (segments.length === 1) {
    name = segments[0]!;
  } else if (ecosystem === 'npm' && segments[0]!.startsWith('@')) {
    name = `${segments[0]}/${segments.slice(1).join('/')}`;
  } else if (ecosystem === 'golang') {
    name = segments.join('/');
  } else {
    namespace = segments.slice(0, -1).join('/');
    name = segments[segments.length - 1]!;
  }

  const qualifiers: Record<string, string> = {};
  if (queryPart) {
    for (const pair of queryPart.split('&')) {
      const [k, v] = pair.split('=');
      if (k && v !== undefined) {
        const dk = safeDecode(k);
        const dv = safeDecode(v);
        if (dk === null || dv === null) return null;
        qualifiers[dk] = dv;
      }
    }
  }

  const displayName = ecosystem === 'maven' && namespace ? `${namespace}:${name}` : name;
  return {
    purl: trimmed,
    ecosystem,
    namespace,
    name: displayName,
    canonicalName: canonicalizePackageName(ecosystem, name, namespace),
    version,
    qualifiers,
  };
}

export function parseStackToken(raw: string): ParsedPurl | null {
  const token = raw.trim();
  if (!token) return null;
  if (token.startsWith('pkg:')) return parsePurl(token);

  if (token.startsWith('cpe:2.3:')) {
    const parts = token.split(':');
    if (parts.length < 6) return null;
    const vendor = parts[3] ?? '*';
    const product = parts[4] ?? '*';
    const rawVer = parts[5] ?? '*';
    if (product === '*') return null;
    const eco = vendor === 'microsoft' ? 'windows' : 'cpe';
    const name = vendor !== '*' ? `${vendor}:${product}` : product;
    const version = rawVer === '*' || rawVer === '-' ? '0.0.0' : rawVer;
    return {
      purl: buildPurl({ ecosystem: eco, name, version }),
      ecosystem: eco,
      name,
      canonicalName: name.toLowerCase(),
      version,
      qualifiers: { cpe: token },
    };
  }

  const slashIdx = token.indexOf('/');
  const colonIdx = token.indexOf(':');
  const sepIdx = slashIdx > 0 && (colonIdx === -1 || slashIdx < colonIdx) ? slashIdx : colonIdx;
  if (sepIdx <= 0) return null;

  const eco = normalizeEcosystem(token.slice(0, sepIdx));
  const rest = token.slice(sepIdx + 1);
  const atIdx = rest.lastIndexOf('@');
  const name = (atIdx > 0 ? rest.slice(0, atIdx) : rest).trim();
  const version = atIdx > 0 ? rest.slice(atIdx + 1).trim() : '';
  if (!name) return null;

  return {
    purl: buildPurl({ ecosystem: eco, name, version }),
    ecosystem: eco,
    name,
    canonicalName: canonicalizePackageName(eco, name),
    version,
    qualifiers: {},
  };
}
