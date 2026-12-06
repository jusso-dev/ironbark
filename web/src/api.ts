import sampleMsSbomSpdx from '../../examples/sboms/contoso-dotnet8-ms-sbom.spdx.json?raw';
import { DATABASE_LABELS } from './types';

export const SAMPLE_MS_SBOM_SPDX = sampleMsSbomSpdx;

export function dbLabel(source: string): string {
  return (DATABASE_LABELS as Record<string, string>)[source] ?? source;
}

export function encodePackagePath(ecosystem: string, name: string): string {
  const encodedName = name.split('/').map(encodeURIComponent).join('/');
  return `${encodeURIComponent(ecosystem)}/${encodedName}`;
}

export async function fetchApi<T>(path: string, init?: RequestInit): Promise<T> {
  const { headers, ...rest } = init ?? {};
  const res = await fetch(path, {
    ...rest,
    headers: {
      Accept: 'application/json',
      ...(rest.body ? { 'Content-Type': 'application/json' } : {}),
      ...(headers as Record<string, string> | undefined),
    },
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`API ${res.status}: ${errText || res.statusText}`);
  }
  return (await res.json()) as T;
}
