import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '@hono/node-server';
import { isValidConnectorId, runConnectorSync } from './connectors/manager.js';
import { pushToSentinel } from './connectors/sentinel.js';
import { IncompleteScan, correlateCve, evaluateStack, ingestSbomIntoEstate } from './cve/correlator.js';
import { IronbarkStore } from './db/database.js';
import { seedEnterpriseDemo } from './db/seed.js';
import { parseSbomOrLockfile } from './sbom/parsers.js';
import { createApp } from './server/app.js';
import { formatCveMarkdown, formatIncidentsMarkdown, formatStackMarkdown } from './server/markdown.js';
import { startStdioMcpServer } from './server/mcp.js';
import { exportSentinelArtifact, normalizeSentinelPushTarget } from './server/operations.js';
import { toSarifReport } from './server/sarif.js';
import {
  ADVISORY_ID_RE,
  APP_VERSION,
  CONNECTOR_IDS,
  SEVERITIES,
  SEVERITY_RANK,
  type Severity,
  type StackEvaluationResult,
} from './types.js';

const BOOLEAN_FLAGS = new Set([
  'live',
  'offline',
  'ingest',
  'no-seed',
  'in-estate',
  'use-gh-auth',
  'fail-on-kev',
  'help',
  'version',
]);

const SHORT_FLAG_ALIASES: Record<string, string> = {
  h: 'help',
  v: 'version',
  f: 'format',
  p: 'port',
};

type CliFlags = Record<string, string | boolean>;

function strFlag(flags: CliFlags, name: string): string | undefined {
  return typeof flags[name] === 'string' ? flags[name] : undefined;
}

export function parseCliArgs(argv: string[]): { positional: string[]; flags: CliFlags } {
  const flags: CliFlags = {};
  const positional: string[] = [];
  let endOfFlags = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (endOfFlags) {
      positional.push(arg);
      continue;
    }
    if (arg === '--') {
      endOfFlags = true;
      continue;
    }

    let key: string | undefined;
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 2) {
        const val = arg.slice(eqIdx + 1);
        flags[arg.slice(2, eqIdx)] = val === 'true' ? true : val === 'false' ? false : val;
        continue;
      }
      key = arg.slice(2);
    } else if (arg.startsWith('-') && arg.length === 2) {
      key = SHORT_FLAG_ALIASES[arg[1]!];
    }

    if (!key) {
      positional.push(arg);
      continue;
    }

    const next = argv[i + 1];
    if (!BOOLEAN_FLAGS.has(key) && next !== undefined && !next.startsWith('-')) {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = true;
    }
  }
  return { positional, flags };
}

export function shouldFailGate(
  evalRes: StackEvaluationResult,
  opts: { failOn?: string; failOnKev?: boolean },
): { failed: boolean; reason?: string; exitCode?: number } {
  if (opts.failOnKev && evalRes.summary.knownExploited > 0) {
    return {
      failed: true,
      reason: `CI gate breached: ${evalRes.summary.knownExploited} CISA KEV finding(s) detected (--fail-on-kev).`,
    };
  }
  if (opts.failOn) {
    const threshold = opts.failOn.trim().toLowerCase() as Severity;
    if ((SEVERITIES as readonly string[]).includes(threshold) && threshold !== 'none') {
      const minRank = SEVERITY_RANK[threshold];
      const breached = evalRes.items.filter((item) => item.status === 'affected' && SEVERITY_RANK[item.worstSeverity] >= minRank);
      if (breached.length > 0) {
        return {
          failed: true,
          reason: `CI gate breached: ${breached.length} affected package(s) at severity >= ${threshold.toUpperCase()} (--fail-on ${threshold}).`,
        };
      }
    }
  }
  if (
    (opts.failOn || opts.failOnKev) &&
    (!evalRes.complete ||
      (opts.failOnKev && !evalRes.kevAvailable) ||
      (opts.failOn && evalRes.items.some((item) => item.advisories.some((a) => a.severity === 'none'))))
  ) {
    return { failed: true, exitCode: 3, reason: 'Incomplete scan: insufficient evidence to pass CI gate.' };
  }
  return { failed: false };
}

export function formatStackTable(evalRes: StackEvaluationResult): string {
  const s = evalRes.summary;
  const headerLines = [
    `Ironbark SBOM Scan (${evalRes.mode}, ${evalRes.checkedDatabases.length} databases)`,
    `Packages: ${s.packages} | Affected: ${s.affected} (C:${s.bySeverity.critical} H:${s.bySeverity.high} M:${s.bySeverity.medium} L:${s.bySeverity.low}) | KEV: ${s.knownExploited} | Clean: ${s.clean} | Undetermined: ${s.undetermined} | Complete: ${evalRes.complete}`,
    '',
  ];

  const rows = evalRes.items.map((item) => [
    `${item.ecosystem}/${item.name}`,
    item.version,
    item.status === 'affected' ? (item.worstSeverity === 'none' ? 'UNRATED' : item.worstSeverity.toUpperCase()) : item.status,
    item.advisories.map((a) => `${a.cveId ?? a.advisoryId}${a.cisaKev ? '[KEV]' : ''}`).join(', ') || '-',
    item.fixedVersion ?? '-',
  ]);
  const headers = ['PACKAGE', 'VERSION', 'STATUS', 'ADVISORIES', 'UPGRADE TO'];
  const widths = headers.map((h, i) => Math.min(48, Math.max(h.length, ...rows.map((r) => r[i]!.length))));
  const fmtRow = (cols: string[]) =>
    cols
      .map((c, i) => {
        const w = widths[i]!;
        return (c.length > w ? `${c.slice(0, Math.max(1, w - 1))}…` : c).padEnd(w);
      })
      .join('  ');

  return [...headerLines, fmtRow(headers), widths.map((w) => '-'.repeat(w)).join('  '), ...rows.map(fmtRow)].join('\n');
}

function initStore(noSeed = false): IronbarkStore {
  const store = new IronbarkStore();
  if (!noSeed && store.isEmpty()) seedEnterpriseDemo(store);
  return store;
}

async function withStore<T>(noSeed: boolean, fn: (store: IronbarkStore) => Promise<T> | T): Promise<T> {
  const store = initStore(noSeed);
  try {
    return await fn(store);
  } finally {
    store.close();
  }
}

function printHelp(): void {
  process.stdout.write(`Ironbark CLI v${APP_VERSION}

Commands:
  ironbark serve [--port 8788] [--host 127.0.0.1] [--no-seed]
  ironbark scan <path> [--live|--offline] [--format table|md|json|sarif] [--ingest] [--repo owner/name] [--fail-on critical|high|medium|low] [--fail-on-kev]
  ironbark cve <CVE-ID> [--offline] [--format md|json]
  ironbark incidents [--live] [--tag microsoft] [--in-estate] [--format md|json]
  ironbark sync <${CONNECTOR_IDS.join('|')}> [--repo owner/name] [--org org] [--use-gh-auth]
  ironbark sentinel <export|push> [--target logs|watchlist|ti|kql|all] [--watchlist alias] [--stream name] [--out path]
  ironbark mcp [--no-seed]
  ironbark seed
`);
}

function failUsage(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

const COMMANDS: Record<string, (positional: string[], flags: CliFlags) => Promise<void> | void> = {
  serve(_positional, flags) {
    const store = initStore(flags['no-seed'] === true);
    const parsedPort = Number.parseInt(String(flags.port ?? process.env.PORT ?? '8788'), 10);
    const port = Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 8788;
    const host = String(flags.host ?? process.env.HOST ?? '127.0.0.1');
    const app = createApp(store);
    const server = serve({ fetch: app.fetch, port, hostname: host }, () => {
      process.stderr.write(`Ironbark listening on http://${host}:${port}\n`);
    });

    let shuttingDown = false;
    const shutdown = (signal: string) => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.stderr.write(`\nReceived ${signal}, shutting down Ironbark gracefully…\n`);
      const finish = () => {
        store.close();
        process.exit(0);
      };
      server.close(finish);
      setTimeout(finish, 3000).unref();
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
  },

  mcp(_positional, flags) {
    startStdioMcpServer(initStore(flags['no-seed'] === true));
  },

  async cve(positional, flags) {
    const cveId = positional[0];
    if (!cveId || !ADVISORY_ID_RE.test(cveId)) {
      failUsage('Usage: ironbark cve <CVE-ID> [--offline] [--format md|json]');
    }
    await withStore(false, async (store) => {
      const live = flags.offline !== true;
      const res = await correlateCve(store, cveId, { live, refreshIncidents: live });
      const out = String(flags.format ?? 'md').toLowerCase() === 'json'
        ? JSON.stringify(res, null, 2)
        : formatCveMarkdown(res.cve, res.blastRadius);
      process.stdout.write(`${out}\n`);
    });
  },

  async scan(positional, flags) {
    const targetPath = positional[0];
    if (!targetPath) {
      failUsage(
        'Usage: ironbark scan <sbom-or-lockfile> [--live|--offline] [--format table|md|json|sarif] [--ingest] [--repo owner/name] [--fail-on critical|high|medium|low] [--fail-on-kev]',
      );
    }
    const resolved = path.resolve(targetPath);
    if (!fs.existsSync(resolved)) failUsage(`File not found: ${resolved}`);

    const parsed = parseSbomOrLockfile(fs.readFileSync(resolved, 'utf8'), path.basename(resolved));
    const live = flags.offline !== true;

    const { evalRes, incompleteIngest } = await withStore(false, async (store) => {
      try {
        const res =
          flags.ingest === true
            ? (await ingestSbomIntoEstate(store, parsed, { repository: strFlag(flags, 'repo'), platform: 'upload', live })).evaluation
            : await evaluateStack(store, parsed.components, { live });
        return { evalRes: res, incompleteIngest: false };
      } catch (error) {
        if (!(error instanceof IncompleteScan)) throw error;
        process.stderr.write(`${error.message}\n`);
        return { evalRes: error.evaluation, incompleteIngest: true };
      }
    });

    const format = String(flags.format ?? 'table').toLowerCase();
    const out =
      format === 'sarif'
        ? JSON.stringify(toSarifReport(evalRes, path.basename(resolved)), null, 2)
        : format === 'json'
          ? JSON.stringify(evalRes, null, 2)
          : format === 'md' || format === 'markdown'
            ? formatStackMarkdown(evalRes)
            : formatStackTable(evalRes);
    process.stdout.write(`${out}\n`);

    const gate = shouldFailGate(evalRes, { failOn: strFlag(flags, 'fail-on'), failOnKev: flags['fail-on-kev'] === true });
    if (gate.failed) {
      process.stderr.write(`${gate.reason}\n`);
      process.exit(gate.exitCode ?? 2);
    }
    if (incompleteIngest) process.exit(3);
  },

  async incidents(_positional, flags) {
    await withStore(false, async (store) => {
      if (flags.live === true) {
        await runConnectorSync(store, 'pwnwatch');
        await runConnectorSync(store, 'cvenow');
      }
      const items = store.listIncidents({ tag: strFlag(flags, 'tag'), inEstate: flags['in-estate'] === true });
      const out = flags.format === 'json' ? JSON.stringify(items, null, 2) : formatIncidentsMarkdown(items);
      process.stdout.write(`${out}\n`);
    });
  },

  async sync(positional, flags) {
    const connector = positional[0];
    if (!connector || !isValidConnectorId(connector)) {
      failUsage(`Usage: ironbark sync <${CONNECTOR_IDS.join('|')}> [--repo owner/name] [--org org] [--use-gh-auth]`);
    }
    const res = await withStore(false, (store) =>
      runConnectorSync(store, connector, {
        target: strFlag(flags, 'repo'),
        org: strFlag(flags, 'org'),
        useGhAuth: flags['use-gh-auth'] === true,
      }),
    );
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    if (!res.ok && res.status === 'error') process.exit(1);
  },

  async sentinel(positional, flags) {
    const action = (positional[0] ?? 'export').toLowerCase();
    if (action !== 'push' && action !== 'export') {
      failUsage('Usage: ironbark sentinel <export|push> [--target logs|watchlist|ti|kql|all] [--watchlist alias] [--stream name] [--out path]');
    }
    if (action === 'push') {
      const res = await withStore(false, (store) =>
        pushToSentinel(store, {
          target: normalizeSentinelPushTarget(strFlag(flags, 'target')),
          watchlistAlias: strFlag(flags, 'watchlist'),
          streamName: strFlag(flags, 'stream'),
        }),
      );
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      if (!res.ok) process.exit(1);
      return;
    }

    const target = (strFlag(flags, 'target') ?? 'kql').toLowerCase();
    const output = await withStore(false, (store) =>
      exportSentinelArtifact(store, target, { watchlistAlias: strFlag(flags, 'watchlist'), kqlFormat: 'raw' }),
    );
    const outPath = strFlag(flags, 'out')?.trim();
    if (outPath) {
      const resolved = path.resolve(outPath);
      fs.writeFileSync(resolved, output, 'utf8');
      process.stdout.write(`Wrote Sentinel ${target} export to ${resolved}\n`);
    } else {
      process.stdout.write(output);
    }
  },

  async seed() {
    await withStore(true, (store) => {
      seedEnterpriseDemo(store);
      process.stdout.write('Seeded Contoso Cloud & Federal demo estate into SQLite.\n');
    });
  },
};

async function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0 || rawArgs[0] === '--help' || rawArgs[0] === '-h' || rawArgs[0] === 'help') {
    printHelp();
    return;
  }
  if (rawArgs[0] === '--version' || rawArgs[0] === '-v') {
    process.stdout.write(`ironbark ${APP_VERSION}\n`);
    return;
  }

  const [cmd = 'help', ...rest] = rawArgs;
  const { positional, flags } = parseCliArgs(rest);
  if (flags.help === true) {
    printHelp();
    return;
  }

  const handler = COMMANDS[cmd];
  if (!handler) {
    printHelp();
    return;
  }
  await handler(positional, flags);
}

function isCliEntrypoint(): boolean {
  if (process.env.VITEST) return false;
  const arg1 = process.argv[1];
  if (!arg1) return false;
  try {
    const resolved = fs.realpathSync(path.resolve(arg1));
    if (import.meta.url === pathToFileURL(resolved).href) return true;
    const base = path.basename(resolved);
    return base === 'ironbark.mjs' || base === 'ironbark' || base === 'cli.js' || base === 'cli.ts';
  } catch {
    return false;
  }
}

if (isCliEntrypoint()) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
    process.exit(1);
  });
}
