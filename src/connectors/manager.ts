import { recomputeEstateScores } from '../cve/correlator.js';
import type { FetchLike } from '../cve/http.js';
import { syncCveNowEarlyWarnings } from '../cve/providers/cvenow.js';
import { syncCisaKev } from '../cve/providers/kev.js';
import { fetchMsrcRecentUpdates } from '../cve/providers/msrc.js';
import { syncPwnWatchIncidents } from '../cve/providers/pwnwatch.js';
import type { IronbarkStore } from '../db/database.js';
import { CONNECTOR_IDS, type ConnectorId, type ConnectorStatus } from '../types.js';
import { isAzureDevOpsConfigured, syncAzureDevOps } from './azure-devops.js';
import { isDefenderDevOpsConfigured, syncDefenderDevOps } from './defender-devops.js';
import { isDefenderXdrConfigured, syncDefenderXdr } from './defender-xdr.js';
import { resolveGitHubToken, syncGitHubOrg, syncGitHubRepository } from './github.js';
import { isSentinelConfigured, syncSentinel } from './sentinel.js';

export function isValidConnectorId(id: string): id is ConnectorId {
  return (CONNECTOR_IDS as readonly string[]).includes(id);
}

interface SyncOpts {
  target?: string;
  org?: string;
  useGhAuth?: boolean;
  fetchFn?: FetchLike;
}

interface SyncOutcome {
  ok: boolean;
  status: ConnectorStatus['lastStatus'];
  synced: number;
  message: string;
  warnings?: string[];
  skipRecord?: boolean;
}

interface ConnectorDef {
  id: ConnectorId;
  name: string;
  category: ConnectorStatus['category'];
  requiresAuth: boolean;
  requiredEnv: string[];
  isConfigured: () => boolean;
  sync: (store: IronbarkStore, opts: SyncOpts) => Promise<SyncOutcome>;
}

const okFromStatus = (res: { status: ConnectorStatus['lastStatus']; synced: number }) =>
  res.status === 'success' || (res.status === 'partial' && res.synced > 0);

const CONNECTORS: ConnectorDef[] = [
  {
    id: 'pwnwatch',
    name: 'pwn.watch Live Security Incidents',
    category: 'intelligence',
    requiresAuth: false,
    requiredEnv: [],
    isConfigured: () => true,
    sync: async (store, opts) => {
      const synced = await syncPwnWatchIncidents(store, { fetchFn: opts.fetchFn });
      return {
        ok: synced > 0,
        status: synced > 0 ? 'success' : 'error',
        synced,
        message: synced > 0 ? `Synced ${synced} live incidents from pwn.watch` : 'No incidents returned from pwn.watch',
      };
    },
  },
  {
    id: 'cvenow',
    name: 'cve.now Early Warnings & Exposure Feed',
    category: 'intelligence',
    requiresAuth: false,
    requiredEnv: ['CVENOW_API_KEY (optional)'],
    isConfigured: () => true,
    sync: async (store, opts) => {
      const synced = await syncCveNowEarlyWarnings(store, { fetchFn: opts.fetchFn });
      return { ok: true, status: 'success', synced, message: `Synced ${synced} early warnings from cve.now` };
    },
  },
  {
    id: 'msrc',
    name: 'Microsoft MSRC Patch Tuesday & SUG v2.0',
    category: 'intelligence',
    requiresAuth: false,
    requiredEnv: [],
    isConfigured: () => true,
    sync: async (store, opts) => {
      const updates = await fetchMsrcRecentUpdates({ store, fetchFn: opts.fetchFn });
      return {
        ok: updates.length > 0,
        status: updates.length > 0 ? 'success' : 'error',
        synced: updates.length,
        message: updates.length > 0 ? `Verified MSRC CVRF feed (${updates[0]?.id} latest release)` : 'MSRC CVRF feed unreachable',
      };
    },
  },
  {
    id: 'kev',
    name: 'CISA Known Exploited Vulnerabilities',
    category: 'intelligence',
    requiresAuth: false,
    requiredEnv: [],
    isConfigured: () => true,
    sync: async (store, opts) => {
      const res = await syncCisaKev(store, { fetchFn: opts.fetchFn });
      if (res.total > 0) await recomputeEstateScores(store);
      return {
        ok: res.total > 0,
        status: res.total > 0 ? 'success' : 'error',
        synced: res.total,
        message:
          res.total > 0
            ? `Synced ${res.total} CISA KEV entries (${res.matched} local CVEs, ${res.updated} updated, ${res.skipped} outside local CVEs, ${res.estateMatches} estate matches)`
            : 'CISA KEV download failed',
      };
    },
  },
  {
    id: 'github',
    name: 'GitHub Dependency Graph & GHAS',
    category: 'source',
    requiresAuth: false,
    requiredEnv: ['GITHUB_TOKEN (optional for public repos)'],
    isConfigured: () => Boolean(resolveGitHubToken()),
    sync: async (store, opts) => {
      if (opts.target) {
        const res = await syncGitHubRepository(store, opts.target, { useGhAuth: opts.useGhAuth, fetchFn: opts.fetchFn });
        return {
          ok: res.ok,
          status: res.ok ? (res.warnings.length > 0 ? 'partial' : 'success') : 'error',
          synced: res.ok ? 1 : 0,
          message: res.ok
            ? `Synced ${opts.target} (${res.componentsCount} components)${res.warnings.length ? `: ${res.warnings[0]}` : ''}`
            : res.warnings[0] ?? 'GitHub sync failed',
          warnings: res.warnings,
        };
      }
      if (opts.org) {
        const res = await syncGitHubOrg(store, opts.org, { useGhAuth: opts.useGhAuth, fetchFn: opts.fetchFn });
        return {
          ok: res.synced > 0,
          status: res.synced > 0 ? 'success' : 'error',
          synced: res.synced,
          message: `Synced ${res.synced} repositories for GitHub org/user ${opts.org}`,
          warnings: res.warnings,
        };
      }
      return {
        ok: false,
        status: 'error',
        synced: 0,
        message: 'Specify repository (owner/name) or organization to sync from GitHub.',
        skipRecord: true,
      };
    },
  },
  {
    id: 'defender-devops',
    name: 'Microsoft Defender for Cloud (DevOps & ARM)',
    category: 'source',
    requiresAuth: true,
    requiredEnv: ['AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET', 'AZURE_SUBSCRIPTION_ID'],
    isConfigured: isDefenderDevOpsConfigured,
    sync: async (store, opts) => {
      const res = await syncDefenderDevOps(store, { fetchFn: opts.fetchFn });
      return { ok: okFromStatus(res), ...res };
    },
  },
  {
    id: 'defender-xdr',
    name: 'Microsoft Defender XDR / MDVM Endpoints',
    category: 'source',
    requiresAuth: true,
    requiredEnv: ['DEFENDER_TENANT_ID', 'DEFENDER_CLIENT_ID', 'DEFENDER_CLIENT_SECRET'],
    isConfigured: isDefenderXdrConfigured,
    sync: async (store, opts) => {
      const res = await syncDefenderXdr(store, { fetchFn: opts.fetchFn });
      return { ok: okFromStatus(res), ...res };
    },
  },
  {
    id: 'azure-devops',
    name: 'Azure DevOps Repos, GHAzDO & SBOM Artifacts',
    category: 'source',
    requiresAuth: true,
    requiredEnv: ['AZDO_ORG_URL', 'AZDO_PAT (or Entra ID AZDO_TENANT_ID/CLIENT_ID/CLIENT_SECRET)', 'AZDO_PROJECT (optional)'],
    isConfigured: isAzureDevOpsConfigured,
    sync: async (store, opts) => {
      const res = await syncAzureDevOps(store, { fetchFn: opts.fetchFn });
      return { ok: okFromStatus(res), ...res };
    },
  },
  {
    id: 'sentinel',
    name: 'Microsoft Sentinel (Incidents, KQL, Watchlists, DCR Logs & STIX TI)',
    category: 'source',
    requiresAuth: true,
    requiredEnv: [
      'SENTINEL_SUBSCRIPTION_ID',
      'SENTINEL_RESOURCE_GROUP',
      'SENTINEL_WORKSPACE_NAME',
      'SENTINEL_WORKSPACE_ID',
      'SENTINEL_DCE_ENDPOINT',
      'SENTINEL_DCR_IMMUTABLE_ID',
    ],
    isConfigured: isSentinelConfigured,
    sync: async (store, opts) => {
      const res = await syncSentinel(store, { fetchFn: opts.fetchFn });
      return { ok: okFromStatus(res), ...res };
    },
  },
];

const CONNECTOR_BY_ID = new Map(CONNECTORS.map((c) => [c.id, c]));

export function getConnectorStatuses(store: IronbarkStore): ConnectorStatus[] {
  return CONNECTORS.map((d) => {
    const configured = d.isConfigured();
    const run = store.getConnectorRun(d.id);
    return {
      id: d.id,
      name: d.name,
      category: d.category,
      configured,
      requiresAuth: d.requiresAuth,
      requiredEnv: d.requiredEnv,
      lastRunAt: run?.lastRunAt ?? null,
      lastStatus: run?.lastStatus ?? (d.requiresAuth && !configured ? 'not_configured' : 'never'),
      lastMessage: run?.lastMessage ?? null,
      recordsSynced: run?.recordsSynced ?? 0,
    };
  });
}

export async function runConnectorSync(
  store: IronbarkStore,
  id: ConnectorStatus['id'],
  opts: SyncOpts = {},
): Promise<{ ok: boolean; status: ConnectorStatus['lastStatus']; synced: number; message: string; warnings?: string[] }> {
  const def = CONNECTOR_BY_ID.get(id);
  if (!def) {
    return {
      ok: false,
      status: 'error',
      synced: 0,
      message: `Unknown connector: ${String(id)}. Valid connectors: ${CONNECTOR_IDS.join(', ')}`,
    };
  }
  const { skipRecord, ...result } = await def.sync(store, opts);
  if (!skipRecord) {
    store.recordConnectorRun({
      connectorId: id,
      status: result.status,
      message: result.message,
      recordsSynced: result.synced,
    });
  }
  return result;
}
