import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '@hono/node-server';
import { isValidConnectorId, runConnectorSync } from './connectors/manager.js';
import {
  buildSentinelLogsPayload,
  buildSentinelStixBundle,
  buildSentinelWatchlistCsv,
  generateSentinelKqlQueries,
  pushToSentinel,
} from './connectors/sentinel.js';
import { IncompleteScan, correlateCve, evaluateStack, ingestSbomIntoEstate } from './cve/correlator.js';
import { IronbarkStore } from './db/database.js';
import { seedEnterpriseDemo } from './db/seed.js';
import { parseSbomOrLockfile } from './sbom/parsers.js';
import { createApp } from './server/app.js';
import { formatCveMarkdown, formatIncidentsMarkdown, formatStackMarkdown } from './server/markdown.js';
import { startStdioMcpServer } from './server/mcp.js';
import { toSarifReport } from './server/sarif.js';
import { ADVISORY_ID_RE, CONNECTOR_IDS, SEVERITIES, SEVERITY_RANK, type Severity, type StackEvaluationResult } from './types.js';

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

export function parseCliArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const flags: Record<string, string | boolean> = {};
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
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 2) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        flags[key] = val === 'true' ? true : val === 'false' ? false : val;
        continue;
      }
      const key = arg.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else if (arg.startsWith('-') && arg.length === 2) {
      const mapped = SHORT_FLAG_ALIASES[arg[1]!];
      if (!mapped) {
        positional.push(arg);
        continue;
      }
      if (BOOLEAN_FLAGS.has(mapped)) {
        flags[mapped] = true;
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags[mapped] = next;
          i += 1;
        } else {
          flags[mapped] = true;
        }
      }
    } else {
      positional.push(arg);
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
      const breached = evalRes.items.filter(
        (item) => item.status === 'affected' && SEVERITY_RANK[item.worstSeverity] >= minRank,
      );
      if (breached.length > 0) {
        return {
          failed: true,
          reason: `CI gate breached: ${breached.length} affected package(s) at severity >= ${threshold.toUpperCase()} (--fail-on ${threshold}).`,
        };
      }
    }
  }
  if ((opts.failOn || opts.failOnKev) && (!evalRes.complete ||
      (opts.failOnKev && !evalRes.kevAvailable) ||
      (opts.failOn && evalRes.items.some(item => item.advisories.some(a => a.severity === 'none'))))) {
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
        const clipped = c.length > w ? `${c.slice(0, Math.max(1, w - 1))}…` : c;
        return clipped.padEnd(w);
      })
      .join('  ');

  return [
    ...headerLines,
    fmtRow(headers),
    widths.map((w) => '-'.repeat(w)).join('  '),
    ...rows.map(fmtRow),
  ].join('\n');
}

function initStore(noSeed = false): IronbarkStore {
  const store = new IronbarkStore();
  if (!noSeed && store.isEmpty()) {
    seedEnterpriseDemo(store);
  }
  return store;
}

function printHelp(): void {
  process.stdout.write(`Ironbark CLI v0.1.0

Commands:
  ironbark serve [--port 8788] [--host 127.0.0.1] [--no-seed]
  ironbark scan <path> [--live|--offline] [--format table|md|json|sarif] [--ingest] [--repo owner/name] [--fail-on critical|high|medium|low] [--fail-on-kev]
  ironbark cve <CVE-ID> [--offline] [--format md|json]
  ironbark incidents [--live] [--tag microsoft] [--in-estate] [--format md|json]
  ironbark sync <${CONNECTOR_IDS.join('|')}> [--repo owner/name] [--org org] [--use-gh-auth]
  ironbark sentinel <export|push> [--target logs|watchlist|ti|kql|all] [--watchlist alias] [--out path]
  ironbark mcp [--no-seed]
  ironbark seed
`);
}

async function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0 || rawArgs[0] === '--help' || rawArgs[0] === '-h' || rawArgs[0] === 'help') {
    printHelp();
    return;
  }
  if (rawArgs[0] === '--version' || rawArgs[0] === '-v') {
    process.stdout.write('ironbark 0.1.0\n');
    return;
  }

  const [cmd = 'help', ...rest] = rawArgs;
  const { positional, flags } = parseCliArgs(rest);

  if (flags.help === true) {
    printHelp();
    return;
  }

  if (cmd === 'serve') {
    const noSeed = flags['no-seed'] === true;
    const store = initStore(noSeed);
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
      server.close(() => {
        store.close();
        process.exit(0);
      });
      setTimeout(() => {
        store.close();
        process.exit(0);
      }, 3000).unref();
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    return;
  }

  if (cmd === 'mcp') {
    const store = initStore(flags['no-seed'] === true);
    startStdioMcpServer(store);
    return;
  }

  if (cmd === 'cve') {
    const cveId = positional[0];
    if (!cveId || !ADVISORY_ID_RE.test(cveId)) {
      process.stderr.write('Usage: ironbark cve <CVE-ID> [--offline] [--format md|json]\n');
      process.exit(1);
    }
    const store = initStore(false);
    const live = flags.offline !== true;
    const format = String(flags.format ?? 'md').toLowerCase();
    const res = await correlateCve(store, cveId, { live, refreshIncidents: live });
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatCveMarkdown(res.cve, res.blastRadius)}\n`);
    }
    store.close();
    return;
  }

  if (cmd === 'scan') {
    const targetPath = positional[0];
    if (!targetPath) {
      process.stderr.write(
        'Usage: ironbark scan <sbom-or-lockfile> [--live|--offline] [--format table|md|json|sarif] [--ingest] [--repo owner/name] [--fail-on critical|high|medium|low] [--fail-on-kev]\n',
      );
      process.exit(1);
    }
    const resolved = path.resolve(targetPath);
    if (!fs.existsSync(resolved)) {
      process.stderr.write(`File not found: ${resolved}\n`);
      process.exit(1);
    }
    const content = fs.readFileSync(resolved, 'utf8');
    const parsed = parseSbomOrLockfile(content, path.basename(resolved));
    const store = initStore(false);
    const live = flags.offline === true ? false : true;
    const ingest = flags.ingest === true;
    const repo = typeof flags.repo === 'string' ? flags.repo : undefined;

    let evalRes: StackEvaluationResult;
    let incompleteIngest = false;
    try {
      evalRes = ingest
        ? (await ingestSbomIntoEstate(store, parsed, { repository: repo, platform: 'upload', live })).evaluation
        : await evaluateStack(store, parsed.components, { live });
    } catch (error) {
      if (!(error instanceof IncompleteScan)) throw error;
      evalRes = error.evaluation;
      incompleteIngest = true;
      process.stderr.write(`${error.message}\n`);
    }

    const format = String(flags.format ?? 'table').toLowerCase();
    if (format === 'sarif') {
      process.stdout.write(`${JSON.stringify(toSarifReport(evalRes, path.basename(resolved)), null, 2)}\n`);
    } else if (format === 'json') {
      process.stdout.write(`${JSON.stringify(evalRes, null, 2)}\n`);
    } else if (format === 'md' || format === 'markdown') {
      process.stdout.write(`${formatStackMarkdown(evalRes)}\n`);
    } else {
      process.stdout.write(`${formatStackTable(evalRes)}\n`);
    }
    store.close();

    const gate = shouldFailGate(evalRes, {
      failOn: typeof flags['fail-on'] === 'string' ? flags['fail-on'] : undefined,
      failOnKev: flags['fail-on-kev'] === true,
    });
    if (gate.failed) {
      process.stderr.write(`${gate.reason}\n`);
      process.exit(gate.exitCode ?? 2);
    }
    if (incompleteIngest) process.exit(3);
    return;
  }

  if (cmd === 'incidents') {
    const store = initStore(false);
    if (flags.live === true) {
      await runConnectorSync(store, 'pwnwatch');
      await runConnectorSync(store, 'cvenow');
    }
    const items = store.listIncidents({
      tag: typeof flags.tag === 'string' ? flags.tag : undefined,
      inEstate: flags['in-estate'] === true,
    });
    if (flags.format === 'json') {
      process.stdout.write(`${JSON.stringify(items, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatIncidentsMarkdown(items)}\n`);
    }
    store.close();
    return;
  }

  if (cmd === 'sync') {
    const connector = positional[0];
    if (!connector || !isValidConnectorId(connector)) {
      process.stderr.write(
        `Usage: ironbark sync <${CONNECTOR_IDS.join('|')}> [--repo owner/name] [--org org] [--use-gh-auth]\n`,
      );
      process.exit(1);
    }
    const store = initStore(false);
    const res = await runConnectorSync(store, connector, {
      target: typeof flags.repo === 'string' ? flags.repo : undefined,
      org: typeof flags.org === 'string' ? flags.org : undefined,
      useGhAuth: flags['use-gh-auth'] === true,
    });
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    store.close();
    if (!res.ok && res.status === 'error') process.exit(1);
    return;
  }

  if (cmd === 'sentinel') {
    const action = (positional[0] ?? 'export').toLowerCase();
    const store = initStore(false);
    if (action === 'push') {
      const rawTarget = typeof flags.target === 'string' ? flags.target.toLowerCase() : 'all';
      const target = rawTarget === 'logs' || rawTarget === 'watchlist' || rawTarget === 'ti' ? rawTarget : 'all';
      const res = await pushToSentinel(store, {
        target,
        watchlistAlias: typeof flags.watchlist === 'string' ? flags.watchlist : undefined,
        streamName: typeof flags.stream === 'string' ? flags.stream : undefined,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      store.close();
      if (!res.ok) process.exit(1);
      return;
    }

    if (action === 'export') {
      const target = typeof flags.target === 'string' ? flags.target.toLowerCase() : 'kql';
      let output: string;
      if (target === 'watchlist') {
        output = buildSentinelWatchlistCsv(store).csv;
      } else if (target === 'stix' || target === 'ti') {
        output = `${JSON.stringify(buildSentinelStixBundle(store), null, 2)}\n`;
      } else if (target === 'logs') {
        output = `${JSON.stringify(buildSentinelLogsPayload(store), null, 2)}\n`;
      } else {
        const queries = generateSentinelKqlQueries(store, {
          watchlistAlias: typeof flags.watchlist === 'string' ? flags.watchlist : undefined,
        });
        output = `${queries.map((q) => `// ${q.name} (${q.tactic})\n// ${q.description}\n${q.kql};\n`).join('\n')}`;
      }
      if (typeof flags.out === 'string' && flags.out.trim()) {
        fs.writeFileSync(path.resolve(flags.out), output, 'utf8');
        process.stdout.write(`Wrote Sentinel ${target} export to ${path.resolve(flags.out)}\n`);
      } else {
        process.stdout.write(output);
      }
      store.close();
      return;
    }

    store.close();
    process.stderr.write('Usage: ironbark sentinel <export|push> [--target logs|watchlist|ti|kql|all] [--watchlist alias] [--out path]\n');
    process.exit(1);
  }

  if (cmd === 'seed') {
    const store = new IronbarkStore();
    seedEnterpriseDemo(store);
    process.stdout.write('Seeded Contoso Cloud & Federal demo estate into SQLite.\n');
    store.close();
    return;
  }

  printHelp();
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
