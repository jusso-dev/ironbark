export interface ParsedVersion {
  parts: number[];
  prerelease: string[];
  raw: string;
}

const PEP440_SUFFIX_RE = /^(\d+)(a|alpha|b|beta|rc|c|pre|preview|dev|post)(\d*)$/i;
const PEP440_STANDALONE_RE = /^(a|alpha|b|beta|rc|c|pre|preview|dev|post)(\d*)$/i;

function normalizePreTag(tag: string): string {
  const low = tag.toLowerCase();
  if (low === 'a') return 'alpha';
  if (low === 'b') return 'beta';
  if (low === 'c' || low === 'pre' || low === 'preview') return 'rc';
  return low;
}

export function isValidVersionString(raw: string): boolean {
  const cleaned = raw.trim().replace(/^[vV]/, '');
  return /^\d+(?:\.\d+)*/.test(cleaned);
}

export function parseVersion(raw: string): ParsedVersion {
  const cleaned = raw.trim().replace(/^[vV]/, '').split('+')[0] ?? raw.trim();
  const dashIdx = cleaned.indexOf('-');
  const core = dashIdx === -1 ? cleaned : cleaned.slice(0, dashIdx);
  const pre: string[] = dashIdx === -1 ? [] : cleaned.slice(dashIdx + 1).split('.').filter(Boolean);

  const parts: number[] = [];
  for (const seg of core.split('.')) {
    const pep = seg.match(PEP440_SUFFIX_RE);
    if (pep) {
      parts.push(Number.parseInt(pep[1]!, 10));
      const tag = normalizePreTag(pep[2]!);
      if (tag === 'post') {
        while (parts.length < 4) parts.push(0);
        parts.push(pep[3] ? Number.parseInt(pep[3], 10) : 1);
      } else {
        pre.push(tag);
        if (pep[3]) pre.push(pep[3]);
      }
      continue;
    }
    const standalone = seg.match(PEP440_STANDALONE_RE);
    if (standalone) {
      const tag = normalizePreTag(standalone[1]!);
      if (tag === 'post') {
        while (parts.length < 4) parts.push(0);
        parts.push(standalone[2] ? Number.parseInt(standalone[2], 10) : 1);
      } else {
        pre.push(tag);
        if (standalone[2]) pre.push(standalone[2]);
      }
      continue;
    }
    const m = seg.match(/^\d+/);
    parts.push(m ? Number.parseInt(m[0], 10) : 0);
  }
  while (parts.length < 4) parts.push(0);
  return { parts, prerelease: pre, raw };
}

export function compareVersions(aRaw: string, bRaw: string): number {
  if (aRaw === bRaw) return 0;
  const a = parseVersion(aRaw);
  const b = parseVersion(bRaw);
  const maxLen = Math.max(a.parts.length, b.parts.length);
  for (let i = 0; i < maxLen; i += 1) {
    const av = a.parts[i] ?? 0;
    const bv = b.parts[i] ?? 0;
    if (av < bv) return -1;
    if (av > bv) return 1;
  }

  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;

  const maxPre = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < maxPre; i += 1) {
    const ap = a.prerelease[i];
    const bp = b.prerelease[i];
    if (ap === undefined) return -1;
    if (bp === undefined) return 1;
    const an = /^\d+$/.test(ap) ? Number.parseInt(ap, 10) : null;
    const bn = /^\d+$/.test(bp) ? Number.parseInt(bp, 10) : null;
    if (an !== null && bn !== null) {
      if (an < bn) return -1;
      if (an > bn) return 1;
    } else if (an !== null) {
      return -1;
    } else if (bn !== null) {
      return 1;
    } else if (ap !== bp) {
      return ap < bp ? -1 : 1;
    }
  }
  return 0;
}

export interface StructuredRange {
  introduced?: string;
  fixed?: string;
  lastAffected?: string;
}

function isVersionInSingleRange(version: string, trimmed: string): boolean {
  if (!trimmed) return false;

  // NuGet exact version bracket e.g. [1.2.3]
  if (trimmed.startsWith('[') && trimmed.endsWith(']') && !trimmed.includes(',')) {
    const exact = trimmed.slice(1, -1).trim();
    return Boolean(exact) && compareVersions(version, exact) === 0;
  }

  // Support NuGet interval notation e.g. [6.0.0, 6.0.35) or (, 13.0.1)
  if ((trimmed.startsWith('[') || trimmed.startsWith('(')) && (trimmed.endsWith(']') || trimmed.endsWith(')')) && trimmed.includes(',')) {
    const lowerInc = trimmed.startsWith('[');
    const upperInc = trimmed.endsWith(']');
    const inner = trimmed.slice(1, -1);
    const [loRaw, hiRaw] = inner.split(',').map((s) => s.trim());
    if (loRaw) {
      const cmp = compareVersions(version, loRaw);
      if (lowerInc ? cmp < 0 : cmp <= 0) return false;
    }
    if (hiRaw) {
      const cmp = compareVersions(version, hiRaw);
      if (upperInc ? cmp > 0 : cmp >= 0) return false;
    }
    return Boolean(loRaw || hiRaw);
  }

  // Support comma-separated clauses e.g. ">= 4.0.0, < 4.18.0" or space-separated ">=4.0.0 <4.18.0"
  const clauses = trimmed
    .split(/\s*,\s*|\s+(?=(?:>=|<=|!=|==|>|<|=))/)
    .map((c) => c.trim())
    .filter(Boolean);

  if (clauses.length === 0) return false;

  for (const clause of clauses) {
    const match = clause.match(/^(>=|<=|!=|==|>|<|=)?\s*(.+)$/);
    if (!match) return false;
    const op = match[1] ?? '=';
    const target = (match[2] ?? '').trim();
    if (!target) return false;
    if (target === '*') continue;

    const cmp = compareVersions(version, target);
    if (op === '>=' && cmp < 0) return false;
    if (op === '>' && cmp <= 0) return false;
    if (op === '<=' && cmp > 0) return false;
    if (op === '<' && cmp >= 0) return false;
    if (op === '!=' && cmp === 0) return false;
    if ((op === '=' || op === '==') && cmp !== 0) return false;
  }

  return true;
}

export function isVersionInRange(version: string, spec: string | StructuredRange): boolean {
  if (!version) return false;

  if (typeof spec !== 'string') {
    if (spec.introduced && spec.introduced !== '0') {
      if (compareVersions(version, spec.introduced) < 0) return false;
    }
    if (spec.fixed) {
      if (compareVersions(version, spec.fixed) >= 0) return false;
    }
    if (spec.lastAffected) {
      if (compareVersions(version, spec.lastAffected) > 0) return false;
    }
    return Boolean(spec.introduced || spec.fixed || spec.lastAffected);
  }

  const trimmed = spec.trim();
  if (!trimmed) return false;

  // Support OR-separated ranges e.g. ">= 1.0.0 < 1.2.3 || >= 2.0.0 < 2.1.0"
  if (trimmed.includes('||')) {
    return trimmed.split('||').some((part) => isVersionInSingleRange(version, part.trim()));
  }

  return isVersionInSingleRange(version, trimmed);
}

export function pickHighestFixedVersion(versions: string[]): string | null {
  const unique = Array.from(new Set(versions.map((v) => v.trim()).filter(Boolean)));
  if (unique.length === 0) return null;
  const valid = unique.filter(isValidVersionString);
  const candidates = valid.length > 0 ? valid : unique;
  candidates.sort(compareVersions);
  return candidates[candidates.length - 1] ?? null;
}
