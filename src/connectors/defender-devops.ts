import { ingestSbomIntoEstate } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import { normalizeSeverityLabel } from '../cve/risk.js';
import type { IronbarkStore } from '../db/database.js';
import { buildPurl, canonicalizePackageName } from '../sbom/purl.js';
import { maxSeverity, type NormalizedComponent, type ParsedSbomInput, type RuntimeAsset, type Severity } from '../types.js';

const ARM_ORIGIN = 'https://management.azure.com';
const ARG_URL = `${ARM_ORIGIN}/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01`;
const SECURITY_CONNECTORS_API_VERSION = '2024-03-01-preview';
const DEVOPS_ARM_API_VERSION = '2024-04-01';
const MAX_ARG_PAGES = 10;

export function isDefenderDevOpsConfigured(): boolean {
  return Boolean(
    process.env.AZURE_ACCESS_TOKEN?.trim() ||
      (process.env.AZURE_TENANT_ID?.trim() &&
        process.env.AZURE_CLIENT_ID?.trim() &&
        process.env.AZURE_CLIENT_SECRET?.trim()),
  );
}

function resolveSubscriptions(): string[] {
  const multi = (process.env.AZURE_SUBSCRIPTION_IDS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const single = process.env.AZURE_SUBSCRIPTION_ID?.trim();
  const set = new Set<string>(multi);
  if (single) set.add(single);
  return Array.from(set);
}

async function acquireArmToken(fetchFn: FetchLike): Promise<string | null> {
  if (process.env.AZURE_ACCESS_TOKEN?.trim()) return process.env.AZURE_ACCESS_TOKEN.trim();
  const tenantId = process.env.AZURE_TENANT_ID?.trim();
  const clientId = process.env.AZURE_CLIENT_ID?.trim();
  const clientSecret = process.env.AZURE_CLIENT_SECRET?.trim();
  if (!tenantId || !clientId || !clientSecret) return null;

  const body = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    grant_type: 'client_credentials',
    scope: 'https://management.azure.com/.default',
  });

  const res = await fetchFn(
    `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!res.ok) return null;
  const data = (await res.json()) as { access_token?: string };
  return data.access_token ?? null;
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
      options: {
        $top: 1000,
        resultFormat: 'objectArray',
        ...(skipToken ? { $skipToken: skipToken } : {}),
      },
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

    const json = (await res.json()) as {
      data?: Array<Record<string, unknown>>;
      $skipToken?: string;
    };
    if (Array.isArray(json.data)) {
      rows.push(...json.data);
    }

    const nextToken = typeof json.$skipToken === 'string' && json.$skipToken.trim() ? json.$skipToken.trim() : undefined;
    if (!nextToken || seenTokens.has(nextToken)) break;
    seenTokens.add(nextToken);
    skipToken = nextToken;
  }

  return rows;
}

function extractCves(rawCveField: unknown, displayName: string): string[] {
  const cves = new Set<string>();
  const re = /\bCVE-\d{4}-\d{4,7}\b/gi;
  if (Array.isArray(rawCveField)) {
    for (const item of rawCveField) {
      if (typeof item === 'string') {
        for (const m of item.match(re) ?? []) cves.add(m.toUpperCase());
      } else if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        for (const val of [rec.title, rec.id, rec.cveId, rec.link]) {
          if (typeof val === 'string') {
            for (const m of val.match(re) ?? []) cves.add(m.toUpperCase());
          }
        }
      }
    }
  } else if (typeof rawCveField === 'string') {
    for (const m of rawCveField.match(re) ?? []) cves.add(m.toUpperCase());
  }
  for (const m of displayName.match(re) ?? []) cves.add(m.toUpperCase());
  return Array.from(cves);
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
  if (ghMatch?.[1] && ghMatch[2]) {
    return { platform: 'github', fullName: `${ghMatch[1]}/${ghMatch[2]}` };
  }
  const azdoMatch = resourceId.match(/azuredevopsorgs\/([^/]+)\/projects\/[^/]+\/repos\/([^/]+)/i);
  if (azdoMatch?.[1] && azdoMatch[2]) {
    return { platform: 'azure-devops', fullName: `${azdoMatch[1]}/${azdoMatch[2]}` };
  }
  return null;
}

export async function syncDefenderDevOps(
  store: IronbarkStore,
  opts: { fetchFn?: FetchLike; liveCveCheck?: boolean } = {},
): Promise<{ status: 'success' | 'partial' | 'not_configured' | 'error'; synced: number; message: string }> {
  const fetchFn = opts.fetchFn ?? fetch;
  if (!isDefenderDevOpsConfigured()) {
    return {
      status: 'not_configured',
      synced: 0,
      message: 'Configure AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET (or AZURE_ACCESS_TOKEN) and AZURE_SUBSCRIPTION_ID.',
    };
  }

  const token = await acquireArmToken(fetchFn);
  if (!token) {
    return { status: 'error', synced: 0, message: 'Failed to acquire Entra ID OAuth2 token for Azure ARM.' };
  }

  const subscriptions = resolveSubscriptions();
  const headers = {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };

  let connectorsDiscovered = 0;
  let devopsReposUpdated = 0;
  let assetsSynced = 0;
  const warnings: string[] = [];

  try {
    // 1. Enumerate Defender for Cloud Security Connectors & DevOps Configurations per subscription
    for (const subId of subscriptions) {
      const connRes = await fetchFn(
        `${ARM_ORIGIN}/subscriptions/${encodeURIComponent(subId)}/providers/Microsoft.Security/securityConnectors?api-version=${SECURITY_CONNECTORS_API_VERSION}`,
        { headers, signal: AbortSignal.timeout(10000) },
      );
      if (connRes.ok) {
        const json = (await connRes.json()) as {
          value?: Array<{ id?: string; name?: string; properties?: { environmentName?: string } }>;
        };
        const connectors = json.value ?? [];
        connectorsDiscovered += connectors.length;

        // Inspect DevOps security connectors (GitHub / AzureDevOps) via official ARM 2024-04-01 API
        for (const conn of connectors) {
          const envName = (conn.properties?.environmentName ?? '').toLowerCase();
          if (!conn.id || (!envName.includes('github') && !envName.includes('azuredevops') && !envName.includes('gitlab'))) {
            continue;
          }
          const devopsBase = `${ARM_ORIGIN}${conn.id}/devops/default`;
          if (envName.includes('github')) {
            const ownersRes = await fetchFn(`${devopsBase}/gitHubOwners?api-version=${DEVOPS_ARM_API_VERSION}`, {
              headers,
              signal: AbortSignal.timeout(10000),
            }).catch(() => null);
            if (ownersRes?.ok) {
              const ownersJson = (await ownersRes.json()) as { value?: Array<{ name?: string }> };
              for (const owner of (ownersJson.value ?? []).slice(0, 10)) {
                if (!owner.name) continue;
                const reposRes = await fetchFn(
                  `${devopsBase}/gitHubOwners/${encodeURIComponent(owner.name)}/repos?api-version=${DEVOPS_ARM_API_VERSION}`,
                  { headers, signal: AbortSignal.timeout(10000) },
                ).catch(() => null);
                if (reposRes?.ok) {
                  const reposJson = (await reposRes.json()) as {
                    value?: Array<{ name?: string; properties?: { repoUrl?: string; onboardingState?: string } }>;
                  };
                  for (const repo of reposJson.value ?? []) {
                    if (!repo.name) continue;
                    const repoId = `github:${owner.name}/${repo.name}`;
                    const existing = store.getRepository(repoId);
                    if (existing) {
                      store.upsertRepository({
                        ...existing,
                        defenderPosture: {
                          ...existing.defenderPosture,
                          connectorConfigured: true,
                          devopsConnectorName: conn.name ?? existing.defenderPosture.devopsConnectorName ?? null,
                        },
                      });
                      devopsReposUpdated += 1;
                    }
                  }
                }
              }
            }
          } else if (envName.includes('azuredevops')) {
            const orgsRes = await fetchFn(`${devopsBase}/azureDevOpsOrgs?api-version=${DEVOPS_ARM_API_VERSION}`, {
              headers,
              signal: AbortSignal.timeout(10000),
            }).catch(() => null);
            if (orgsRes?.ok) {
              const orgsJson = (await orgsRes.json()) as { value?: Array<{ name?: string }> };
              for (const org of (orgsJson.value ?? []).slice(0, 10)) {
                if (!org.name) continue;
                for (const existing of store.listRepositories({ platform: 'azure-devops' })) {
                  if (existing.owner.toLowerCase() === org.name.toLowerCase()) {
                    store.upsertRepository({
                      ...existing,
                      defenderPosture: {
                        ...existing.defenderPosture,
                        connectorConfigured: true,
                        devopsConnectorName: conn.name ?? existing.defenderPosture.devopsConnectorName ?? null,
                      },
                    });
                    devopsReposUpdated += 1;
                  }
                }
              }
            }
          }
        }
      }
    }

    // 2. Query Azure Resource Graph for Defender for Cloud vulnerability & DevOps subassessments (with $skipToken pagination)
    const argQuery = `securityresources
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

    let rows: Array<Record<string, unknown>> = [];
    try {
      rows = await queryAzureResourceGraph(argQuery, subscriptions, headers, fetchFn);
    } catch (err) {
      warnings.push(err instanceof Error ? err.message : String(err));
    }

    // Group subassessments by DevOps repository vs Cloud Runtime Asset (ACR/AKS/VM/AppService)
    const devopsPostureTally = new Map<
      string,
      { platform: 'github' | 'azure-devops'; fullName: string; code: number; iac: number; secret: number; deps: number }
    >();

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
      const resourceId =
        typeof r.resourceId === 'string' && r.resourceId
          ? r.resourceId
          : typeof r.properties_resourceDetails_id === 'string' && r.properties_resourceDetails_id
            ? r.properties_resourceDetails_id
            : typeof r.id === 'string'
              ? r.id
              : '';
      if (!resourceId) continue;

      const displayName =
        typeof r.displayName === 'string'
          ? r.displayName
          : typeof r.properties_displayName === 'string'
            ? r.properties_displayName
            : typeof r.name === 'string'
              ? r.name
              : 'defender-cloud-finding';
      const category = typeof r.category === 'string' ? r.category.toLowerCase() : '';
      const rawSeverity =
        typeof r.severity === 'string'
          ? r.severity
          : typeof r.properties_status_severity === 'string'
            ? r.properties_status_severity
            : 'medium';
      const sev: Severity = normalizeSeverityLabel(rawSeverity) ?? 'medium';

      // 2a. DevOps repository findings (Code / IaC / Secrets / Dependencies)
      const repoHint = extractRepoHint(resourceId);
      if (repoHint) {
        const key = `${repoHint.platform}:${repoHint.fullName}`;
        const tally = devopsPostureTally.get(key) ?? { ...repoHint, code: 0, iac: 0, secret: 0, deps: 0 };
        if (category.includes('secret')) {
          // Counts only; never persist matched secret snippets
          tally.secret += 1;
        } else if (category.includes('iac') || category.includes('infrastructure')) {
          tally.iac += 1;
        } else if (category.includes('depend') || category.includes('vuln')) {
          tally.deps += 1;
        } else {
          tally.code += 1;
        }
        devopsPostureTally.set(key, tally);
        continue;
      }

      // 2b. Cloud workload / container registry / VM vulnerability findings
      const assessedType = typeof r.assessedResourceType === 'string' ? r.assessedResourceType : '';
      const imageDigest = typeof r.imageDigest === 'string' && r.imageDigest ? r.imageDigest : null;
      const repoName = typeof r.repositoryName === 'string' && r.repositoryName ? r.repositoryName : null;
      const assetName =
        repoName ||
        resourceId.split('/').filter(Boolean).pop() ||
        (typeof r.name === 'string' ? r.name : 'defender-cloud-resource');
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
          platform:
            source === 'acr'
              ? 'Azure Container Registry (Defender for Containers)'
              : source === 'aks'
                ? 'Azure Kubernetes Service (Defender for Containers)'
                : source === 'app-service'
                  ? 'Azure App Service (Defender for Cloud)'
                  : 'Azure Resource (Defender for Cloud)',
          imageDigest,
          linkedRepoId: matchedRepo?.id ?? null,
          worstSeverity: 'none',
          components: new Map(),
        };
        assetBuckets.set(assetId, bucket);
      }
      bucket.worstSeverity = maxSeverity(bucket.worstSeverity, sev);
      if (imageDigest && !bucket.imageDigest) bucket.imageDigest = imageDigest;

      const cves = extractCves(r.cve, displayName);
      const pkgName =
        (typeof r.softwareName === 'string' && r.softwareName.trim()) ||
        repoName ||
        (typeof r.name === 'string' && r.name.trim()) ||
        'cloud-component';
      const pkgVer = (typeof r.softwareVersion === 'string' && r.softwareVersion.trim()) || '0.0.0';
      const ecosystem = source === 'acr' ? 'oci' : 'generic';
      const purl = buildPurl({ ecosystem, name: pkgName, version: pkgVer });
      let comp = bucket.components.get(purl);
      if (!comp) {
        comp = {
          purl,
          ecosystem,
          name: pkgName,
          canonicalName: canonicalizePackageName(ecosystem, pkgName),
          version: pkgVer,
          scope: 'runtime',
          relationship: 'direct',
          defenderFindings: [],
        };
        bucket.components.set(purl, comp);
      }
      for (const cveId of cves) {
        comp.defenderFindings!.push({ cveId, severity: sev });
      }
    }

    // Persist DevOps repository posture updates from ARG
    for (const [repoId, tally] of devopsPostureTally) {
      const existing = store.getRepository(repoId);
      if (existing) {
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
    }

    // Persist Cloud Runtime Assets with real Defender CVE findings & computed risk scores
    for (const bucket of assetBuckets.values()) {
      const existing = store.getRuntimeAsset(bucket.id);
      const comps = Array.from(bucket.components.values());
      const hasFindings = comps.some((c) => (c.defenderFindings?.length ?? 0) > 0);
      const baseRisk =
        bucket.worstSeverity === 'critical'
          ? 85
          : bucket.worstSeverity === 'high'
            ? 70
            : bucket.worstSeverity === 'medium'
              ? 48
              : 24;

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
        riskScore: baseRisk,
        worstSeverity: bucket.worstSeverity,
        kevCount: 0,
        componentCount: comps.length,
        affectedComponentCount: hasFindings ? comps.filter((c) => (c.defenderFindings?.length ?? 0) > 0).length : comps.length,
        lastSeenAt: new Date().toISOString(),
        syntheticDemo: false,
      };

      if (hasFindings) {
        const parsed: ParsedSbomInput = {
          format: 'defender-mdvm',
          toolName: 'Microsoft Defender for Cloud',
          documentName: asset.name,
          components: comps,
          vexStatements: [],
          warnings: [],
        };
        await ingestSbomIntoEstate(store, parsed, {
          asset,
          sourceType: 'defender-mdvm',
          live: opts.liveCveCheck ?? false,
          fetchFn,
        });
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
