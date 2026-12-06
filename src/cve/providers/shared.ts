import type { DatabaseId, Severity, SourceProvenance } from '../../types.js';
import { normalizeSeverityLabel, severityFromCvss } from '../risk.js';

export function failProvenance(
  source: DatabaseId,
  status: number,
  error?: string,
  fetchedAt = new Date().toISOString(),
  notFoundStatuses: number[] = [404],
): SourceProvenance {
  return {
    source,
    status: notFoundStatuses.includes(status) ? 'not_found' : 'error',
    fetchedAt,
    summary: error,
  };
}

export function resolveSeverity(label?: string | null, cvssScore?: number | null): Severity {
  return normalizeSeverityLabel(label) ?? severityFromCvss(cvssScore);
}

export function deriveSsvcDecision(exploitation?: string | null, automatable?: string | null): string {
  const exp = exploitation?.toLowerCase();
  if (exp === 'active') return 'Act';
  if (exp === 'poc') return 'Attend';
  if (automatable?.toLowerCase() === 'yes') return 'Track*';
  return 'Track';
}

export function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export function pushToMap<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}
