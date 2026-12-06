import type { FetchLike } from '../cve/http.js';
import { normalizeSeverityLabel } from '../cve/risk.js';
import type { IronbarkStore } from '../db/database.js';
import { extractCveIds, maxSeverity, type NormalizedComponent, type RuntimeAsset, type Severity } from '../types.js';
import {
  acquireEntraToken,
  addDefenderComponentFinding,
  hasEntraCredentials,
  ingestDefenderAsset,
  readEntraCredentials,
} from './shared.js';

const ARM_ORIGIN = 'https://management.azure.com';
const ARM_SCOPE = 'https://management.azure.com/.default';
const ARG_URL = `${ARM_ORIGIN}/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01`;
const SECURITY_CONNECTORS_API_VERSION = '2024-03-01-preview';
const DEVOPS_ARM_API_VERSION = '2024-04-01';
const MAX_ARG_PAGES = 10;

const PLATFORM_LABELS: Record<RuntimeAsset['source'], string> = {
  acr: 'Azure Container Registry (Defender for Containers)',
  aks: 'Azure Kubernetes Service (Defender for Containers)',
  'app-service': 'Azure App Service (Defender for Cloud)',
  'defender-cloud': 'Azure Resource (Defender for Cloud)',
  'defender-xdr': 'Endpoint',
};

const BASE_RISK_BY_SEVERITY: Record<Severity, number> = {
  critical: 85,
  high: 70,
  medium: 48,
  low: 24,
  none: 24,
};

export function isDefenderDevOpsConfigured(): boolean {
  return hasEntraCredentials(readEntraCredentials(['AZURE'], ['AZURE_ACCESS_TOKEN']));
}

function resolveSubscriptions(): string[] {
  const set = new Set<string>(
    (process.env.AZURE_SUBSCRIPTION_IDS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const single = process.env.AZURE_SUBSCRIPTION_ID?.trim();
  if (single) set.add(single);
  return Array.from(set);
}

async function queryAzureResourceGraph(
  query: string,
  subscriptions: string[],
  headers: Record<string, string>,
  fetchFn: FetchLike,
): Promise<Array<Record<string, unknown>>> {
  const rows: Array<Record<string, unknown>> = [];
  let skipToken: string | undefined;
  const seenTokens = new Set<string>();

  for (let page = 0; page < MAX_ARG_PAGES; page += 1) {
    const body: Record<string, unknown> = {
      query,
      options: { $top: 1000, resultFormat: 'objectArray', ...(skipToken ? { $skipToken: skipToken } : {}) },
    };
    if (subscriptions.length > 0) body.subscriptions = subscriptions;

    const res = await fetchFn(ARG_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      if (page === 0) throw new Error(`Azure Resource Graph returned HTTP ${res.status}`);
      break;
    }

    const json = (await res.json()) as { data?: Array<Record<string, unknown>>; $skipToken?: string };
    if (Array.isArray(json.data)) rows.push(...json.data);

    const nextToken = typeof json.$skipToken === 'string' && json.$skipToken.trim() ? json.$skipToken.trim() : undefined;
    if (!nextToken || seenTokens.has(nextToken)) break;
    seenTokens.add(nextToken);
    skipToken = nextToken;
  }
  return rows;
}

function extractArgCves(rawCveField: unknown, displayName: string): string[] {
  const texts: Array<string | null | undefined> = [displayName];
  if (Array.isArray(rawCveField)) {
    for (const item of rawCveField) {
      if (typeof item === 'string') texts.push(item);
      else if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        for (const val of [rec.title, rec.id, rec.cveId, rec.link]) {
          if (typeof val === 'string') texts.push(val);
        }
      }
    }
  } else if (typeof rawCveField === 'string') {
    texts.push(rawCveField);
  }
  return extractCveIds(...texts);
}

function detectAssetSource(assessedType: string, resourceId: string): RuntimeAsset['source'] {
  const combined = `${assessedType} ${resourceId}`.toLowerCase();
  if (combined.includes('containerregistry') || combined.includes('microsoft.containerregistry')) return 'acr';
  if (combined.includes('managedclusters') || combined.includes('kubernetes') || combined.includes('aks')) return 'aks';
  if (combined.includes('microsoft.web/sites') || combined.includes('appservice')) return 'app-service';
  return 'defender-cloud';
}

function extractRepoHint(resourceId: string): { platform: 'github' | 'azure-devops'; fullName: string } | null {
  const ghMatch = resourceId.match(/githubowners\/([^/]+)\/repos\/([^/]+)/i);
  if (ghMatch?.[1] && ghMatch[2]) return { platform: 'github', fullName: `${ghMatch[1]}/${ghMatch[2]}` };
  const azdoMatch = resourceId.match(/azuredevopsorgs\/([^/]+)\/projects\/[^/]+\/repos\/([^/]+)/i);
  if (azdoMatch?.[1] && azdoMatch[2]) return { platform: 'azure-devops', fullName: `${azdoMatch[1]}/${azdoMatch[2]}` };
  return null;
}

const ARG_SUBASSESSMENTS_QUERY = `securityresources
| where type == 'microsoft.security/assessments/subassessments'
| extend statusCode = tostring(properties.status.code),
         severity = tostring(properties.status.severity),
         category = tostring(properties.category),
         displayName = tostring(properties.displayName),
         resourceId = coalesce(tostring(properties.resourceDetails.id), tostring(properties.resourceDetails.resourceId), id),
         assessedResourceType = tostring(properties.additionalData.assessedResourceType),
         imageDigest = tostring(properties.additionalData.imageDigest),
         repositoryName = tostring(properties.additionalData.repositoryName),
         softwareName = tostring(properties.additionalData.softwareName),
         softwareVersion = tostring(properties.additionalData.softwareVersion),
         cve = properties.additionalData.cve
| where isempty(statusCode) or statusCode =~ 'Unhealthy'
| project id, name, displayName, severity, category, resourceId, assessedResourceType, imageDigest, repositoryName, softwareName, softwareVersion, cve`;

export async function syncDefenderDevOps(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; liveCveCheck?: boolean } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const creds = readEntraCredentials(['AZURE'], ['AZURE_ACCESS_TOKEN']);
  if (!hasEntraCredentials(creds)) {
    return {
      status: 'not_configured',
      synced: 0,
      message: 'Configure AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET (or AZURE_ACCESS_TOKEN) and AZURE_SUBSCRIPTION_ID.',
    };
  }

  const token = await acquireEntraToken(creds, ARM_SCOPE, fetchFn);
  if (!token) {
    return { status: 'error', synced: 0, message: 'Failed to acquire Entra ID OAuth2 token for Azure ARM.' };
  }

  const subscriptions = resolveSubscriptions();
  const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  const armGetJson = async <T>(url: string): Promise<T | null> => {
    const res = await fetchFn(url, { headers, signal: AbortSignal.timeout(10000) }).catch(() => null);
    return res?.ok ? ((await res.json()) as T) : null;
  };

  let connectorsDiscovered = 0;
  let devopsReposUpdated = 0;
  let assetsSynced = 0;
  const warnings: string[] = [];

  try {
    // 1. Enumerate Defender for Cloud Security Connectors & DevOps Configurations per subscription
    for (const subId of subscriptions) {
      const json = await armGetJson<{ value?: Array<{ id?: string; name?: string; properties?: { environmentName?: string } }> }>(
        `${ARM_ORIGIN}/subscriptions/${encodeURIComponent(subId)}/providers/Microsoft.Security/securityConnectors?api-version=${SECURITY_CONNECTORS_API_VERSION}`,
      );
      const connectors = json?.value ?? [];
      connectorsDiscovered += connectors.length;

      for (const conn of connectors) {
        const envName = (conn.properties?.environmentName ?? '').toLowerCase();
        if (!conn.id) continue;
        const devopsBase = `${ARM_ORIGIN}${conn.id}/devops/default`;
        const markRepoConnected = (existing: NonNullable<ReturnType<IronbarkStore['getRepository']>>) => {
          store.upsertRepository({
            ...existing,
            defenderPosture: {
              ...existing.defenderPosture,
              connectorConfigured: true,
              devopsConnectorName: conn.name ?? existing.defenderPosture.devopsConnectorName ?? null,
            },
          });
          devopsReposUpdated += 1;
        };

        if (envName.includes('github')) {
          const owners = await armGetJson<{ value?: Array<{ name?: string }> }>(
            `${devopsBase}/gitHubOwners?api-version=${DEVOPS_ARM_API_VERSION}`,
          );
          for (const owner of (owners?.value ?? []).slice(0, 10)) {
            if (!owner.name) continue;
            const repos = await armGetJson<{ value?: Array<{ name?: string }> }>(
              `${devopsBase}/gitHubOwners/${encodeURIComponent(owner.name)}/repos?api-version=${DEVOPS_ARM_API_VERSION}`,
            );
            for (const repo of repos?.value ?? []) {
              if (!repo.name) continue;
              const existing = store.getRepository(`github:${owner.name}/${repo.name}`);
              if (existing) markRepoConnected(existing);
            }
          }
        } else if (envName.includes('azuredevops')) {
          const orgs = await armGetJson<{ value?: Array<{ name?: string }> }>(
            `${devopsBase}/azureDevOpsOrgs?api-version=${DEVOPS_ARM_API_VERSION}`,
          );
          const azdoRepos = store.listRepositories({ platform: 'azure-devops' });
          for (const org of (orgs?.value ?? []).slice(0, 10)) {
            if (!org.name) continue;
            for (const existing of azdoRepos) {
              if (existing.owner.toLowerCase() === org.name.toLowerCase()) markRepoConnected(existing);
            }
          }
        }
      }
    }

    // 2. Query Azure Resource Graph for Defender for Cloud vulnerability & DevOps subassessments
    let rows: Array<Record<string, unknown>> = [];
    try {
      rows = await queryAzureResourceGraph(ARG_SUBASSESSMENTS_QUERY, subscriptions, headers, fetchFn);
    } catch (err) {
      warnings.push(err instanceof Error ? err.message : String(err));
    }

    const devopsPostureTally = new Map<string, { code: number; iac: number; secret: number; deps: number }>();
    const assetBuckets = new Map<
      string,
      {
        id: string;
        name: string;
        source: RuntimeAsset['source'];
        platform: string;
        imageDigest: string | null;
        linkedRepoId: string | null;
        worstSeverity: Severity;
        components: Map<string, NormalizedComponent>;
      }
    >();
    const knownRepos = store.listRepositories({ limit: 500 });

    for (const r of rows) {
      const resourceId = (typeof r.resourceId === 'string' && r.resourceId) || (typeof r.id === 'string' ? r.id : '');
      if (!resourceId) continue;

      const displayName =
        (typeof r.displayName === 'string' && r.displayName) ||
        (typeof r.name === 'string' && r.name) ||
        'defender-cloud-finding';
      const category = typeof r.category === 'string' ? r.category.toLowerCase() : '';
      const sev: Severity = normalizeSeverityLabel(typeof r.severity === 'string' ? r.severity : undefined) ?? 'medium';

      const repoHint = extractRepoHint(resourceId);
      if (repoHint) {
        const key = `${repoHint.platform}:${repoHint.fullName}`;
        const tally = devopsPostureTally.get(key) ?? { code: 0, iac: 0, secret: 0, deps: 0 };
        if (category.includes('secret')) tally.secret += 1;
        else if (category.includes('iac') || category.includes('infrastructure')) tally.iac += 1;
        else if (category.includes('depend') || category.includes('vuln')) tally.deps += 1;
        else tally.code += 1;
        devopsPostureTally.set(key, tally);
        continue;
      }

      const assessedType = typeof r.assessedResourceType === 'string' ? r.assessedResourceType : '';
      const imageDigest = typeof r.imageDigest === 'string' && r.imageDigest ? r.imageDigest : null;
      const repoName = typeof r.repositoryName === 'string' && r.repositoryName ? r.repositoryName : null;
      const assetName =
        repoName || resourceId.split('/').filter(Boolean).pop() || (typeof r.name === 'string' ? r.name : 'defender-cloud-resource');
      const source = detectAssetSource(assessedType, resourceId);
      const assetId = `${source}:${assetName}`;

      let bucket = assetBuckets.get(assetId);
      if (!bucket) {
        const matchedRepo = knownRepos.find(
          (repo) =>
            repo.name.toLowerCase() === assetName.toLowerCase() ||
            (repoName && repo.name.toLowerCase() === repoName.split('/').pop()?.toLowerCase()),
        );
        bucket = {
          id: assetId,
          name: assetName,
          source,
          platform: PLATFORM_LABELS[source],
          imageDigest,
          linkedRepoId: matchedRepo?.id ?? null,
          worstSeverity: 'none',
          components: new Map(),
        };
        assetBuckets.set(assetId, bucket);
      }
      bucket.worstSeverity = maxSeverity(bucket.worstSeverity, sev);
      if (imageDigest && !bucket.imageDigest) bucket.imageDigest = imageDigest;

      addDefenderComponentFinding(bucket.components, {
        ecosystem: source === 'acr' ? 'oci' : 'generic',
        name:
          (typeof r.softwareName === 'string' && r.softwareName.trim()) ||
          repoName ||
          (typeof r.name === 'string' && r.name.trim()) ||
          'cloud-component',
        version: (typeof r.softwareVersion === 'string' && r.softwareVersion.trim()) || '0.0.0',
        cveIds: extractArgCves(r.cve, displayName),
        severity: sev,
      });
    }

    for (const [repoId, tally] of devopsPostureTally) {
      const existing = store.getRepository(repoId);
      if (!existing) continue;
      store.upsertRepository({
        ...existing,
        defenderPosture: {
          ...existing.defenderPosture,
          connectorConfigured: true,
          codeScanningAlerts: Math.max(existing.defenderPosture.codeScanningAlerts, tally.code),
          secretScanningAlerts: Math.max(existing.defenderPosture.secretScanningAlerts, tally.secret),
          dependabotAlerts: Math.max(existing.defenderPosture.dependabotAlerts, tally.deps),
          iacMisconfigurations: Math.max(existing.defenderPosture.iacMisconfigurations, tally.iac),
        },
      });
      devopsReposUpdated += 1;
    }

    for (const bucket of assetBuckets.values()) {
      const existing = store.getRuntimeAsset(bucket.id);
      const comps = Array.from(bucket.components.values());
      const hasFindings = comps.some((c) => (c.defenderFindings?.length ?? 0) > 0);
      const asset: RuntimeAsset = {
        id: bucket.id,
        source: bucket.source,
        name: bucket.name,
        platform: bucket.platform,
        osVersion: existing?.osVersion ?? null,
        exposure: existing?.exposure ?? (bucket.source === 'app-service' || bucket.source === 'aks' ? 'internet-facing' : 'internal'),
        criticality: bucket.worstSeverity === 'critical' || bucket.worstSeverity === 'high' ? 'high' : 'medium',
        linkedRepoId: bucket.linkedRepoId ?? existing?.linkedRepoId ?? null,
        imageDigest: bucket.imageDigest ?? existing?.imageDigest ?? null,
        riskScore: BASE_RISK_BY_SEVERITY[bucket.worstSeverity],
        worstSeverity: bucket.worstSeverity,
        kevCount: 0,
        componentCount: comps.length,
        affectedComponentCount: comps.length,
        lastSeenAt: new Date().toISOString(),
        syntheticDemo: false,
      };
      if (hasFindings) {
        await ingestDefenderAsset(store, asset, comps, 'Microsoft Defender for Cloud', { live: opts.liveCveCheck, fetchFn });
      } else {
        store.upsertRuntimeAsset(asset);
      }
      assetsSynced += 1;
    }

    const totalSynced = connectorsDiscovered + devopsReposUpdated + assetsSynced;
    return {
      status: warnings.length > 0 && totalSynced === 0 ? 'error' : warnings.length > 0 ? 'partial' : 'success',
      synced: totalSynced,
      message: `Queried Defender for Cloud ARM & Resource Graph (${connectorsDiscovered} connectors, ${devopsReposUpdated} DevOps repos updated, ${assetsSynced} runtime assets processed${warnings.length ? `; warnings: ${warnings.join('; ')}` : ''}).`,
    };
  } catch (err) {
    return {
      status: 'error',
      synced: connectorsDiscovered + devopsReposUpdated + assetsSynced,
      message: err instanceof Error ? err.message : String(err),
    };
  }
}
