import {
  buildSentinelLogsPayload,
  buildSentinelStixBundle,
  buildSentinelWatchlistCsv,
  generateSentinelKqlQueries,
} from '../connectors/sentinel.js';
import { evaluateStack, ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import type { IronbarkStore } from '../db/database.js';
import { parseSbomOrLockfile, parseStackTokens } from '../sbom/parsers.js';
import type { NormalizedComponent, RepositoryRecord, RuntimeAsset, StackEvaluationResult } from '../types.js';
import { formatSentinelKqlMarkdown } from './markdown.js';

export function loadOverview(store: IronbarkStore, limits: { repos?: number; assets?: number; escalations?: number; incidents?: number } = {}) {
  return {
    stats: store.getIndexStats(),
    repos: store.listRepositories({ limit: limits.repos ?? 10 }),
    assets: store.listRuntimeAssets({ limit: limits.assets ?? 10 }),
    escalations: store.listEscalations({ limit: limits.escalations ?? 10 }),
    incidents: store.listIncidents({ status: 'live', limit: limits.incidents ?? 10 }),
  };
}

export function evaluateRepoStack(
  store: IronbarkStore,
  repo: RepositoryRecord,
  opts: { live?: boolean; fetchFn?: FetchLike } = {},
): Promise<StackEvaluationResult> {
  const comps = repo.latestSbomId ? store.getSbomComponents(repo.latestSbomId) : [];
  return evaluateStack(store, comps, { live: opts.live ?? false, fetchFn: opts.fetchFn });
}

export function evaluateAssetStack(
  store: IronbarkStore,
  asset: RuntimeAsset,
  opts: { fetchFn?: FetchLike } = {},
): Promise<StackEvaluationResult> {
  const sbom = store.listSboms({ assetId: asset.id, limit: 1 })[0];
  const comps = sbom ? store.getSbomComponents(sbom.id) : [];
  return evaluateStack(store, comps, { live: false, fetchFn: opts.fetchFn });
}

export function parsePackageRef(raw: string): { ecosystem: string; name: string } {
  const [ecosystem, ...rest] = raw.trim().split('/');
  if (!ecosystem || rest.length === 0) {
    throw new Error('Expected package as ecosystem/name');
  }
  return { ecosystem, name: rest.join('/') };
}

export type StackOperationResult =
  | {
      kind: 'ingested';
      evaluation: StackEvaluationResult;
      sbom: Awaited<ReturnType<typeof ingestSbomIntoEstate>>['sbom'];
      repository: Awaited<ReturnType<typeof ingestSbomIntoEstate>>['repository'];
    }
  | {
      kind: 'evaluated';
      evaluation: StackEvaluationResult;
      format: string;
      warnings: string[];
    };

export async function evaluateOrIngestStack(
  store: IronbarkStore,
  input: {
    content?: string;
    packages?: string[];
    filename?: string;
    repository?: string;
    platform?: 'github' | 'azure-devops' | 'upload';
    ingest?: boolean;
    live?: boolean;
  },
  opts: { fetchFn?: FetchLike } = {},
): Promise<StackOperationResult> {
  const live = Boolean(input.live);
  let components: NormalizedComponent[] = [];
  let parsedSbom = null;

  if (input.content && input.content.trim()) {
    parsedSbom = parseSbomOrLockfile(input.content, input.filename ?? '');
    components = parsedSbom.components;
  } else if (input.packages && input.packages.length > 0) {
    components = parseStackTokens(input.packages, { dedupe: false });
  }

  if (input.ingest && parsedSbom) {
    const ingested = await ingestSbomIntoEstate(store, parsedSbom, {
      repository: input.repository,
      platform: input.platform,
      live,
      fetchFn: opts.fetchFn,
    });
    return { kind: 'ingested', evaluation: ingested.evaluation, sbom: ingested.sbom, repository: ingested.repository };
  }

  const evaluation = await evaluateStack(store, components, { live, fetchFn: opts.fetchFn });
  return {
    kind: 'evaluated',
    evaluation,
    format: parsedSbom?.format ?? 'stack-list',
    warnings: parsedSbom?.warnings ?? [],
  };
}

export function normalizeSentinelPushTarget(raw?: string): 'logs' | 'watchlist' | 'ti' | 'all' {
  const lower = raw?.toLowerCase();
  return lower === 'logs' || lower === 'watchlist' || lower === 'ti' ? lower : 'all';
}

export function exportSentinelArtifact(
  store: IronbarkStore,
  artifact: string,
  opts: { watchlistAlias?: string; kqlFormat?: 'markdown' | 'raw' } = {},
): string {
  const target = artifact.toLowerCase();
  if (target === 'watchlist') return buildSentinelWatchlistCsv(store).csv;
  if (target === 'stix' || target === 'ti') return `${JSON.stringify(buildSentinelStixBundle(store), null, 2)}\n`;
  if (target === 'logs') return `${JSON.stringify(buildSentinelLogsPayload(store), null, 2)}\n`;
  const queries = generateSentinelKqlQueries(store, { watchlistAlias: opts.watchlistAlias });
  if (opts.kqlFormat === 'raw') {
    return queries.map((q) => `// ${q.name} (${q.tactic})\n// ${q.description}\n${q.kql};\n`).join('\n');
  }
  return formatSentinelKqlMarkdown(queries);
}
