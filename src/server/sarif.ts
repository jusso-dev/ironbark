import crypto from 'node:crypto';
import type { Severity, StackAdvisoryMatch, StackEvaluationResult } from '../types.js';

function defaultSecuritySeverity(sev: Severity, cvss: number | null): string {
  if (cvss !== null && !Number.isNaN(cvss)) return cvss.toFixed(1);
  switch (sev) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.8';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.1';
    default:
      return '1.0';
  }
}

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

function resolveHelpUri(adv: StackAdvisoryMatch): string | undefined {
  if (adv.cveId) {
    if (adv.sources.includes('msrc')) {
      return `https://msrc.microsoft.com/update-guide/vulnerability/${adv.cveId}`;
    }
    return `https://nvd.nist.gov/vuln/detail/${adv.cveId}`;
  }
  if (/^GHSA-/i.test(adv.advisoryId)) {
    return `https://github.com/advisories/${adv.advisoryId}`;
  }
  if (adv.advisoryId) {
    return `https://osv.dev/vulnerability/${encodeURIComponent(adv.advisoryId)}`;
  }
  return undefined;
}

function fingerprintFor(artifactUri: string, purl: string, ruleId: string): string {
  return crypto.createHash('sha256').update(`${artifactUri}|${purl}|${ruleId}`).digest('hex').slice(0, 32);
}

export function toSarifReport(result: StackEvaluationResult, artifactUri = 'sbom-manifest.json'): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const sarifResults: Array<Record<string, unknown>> = [];

  for (const item of result.items) {
    if (item.status !== 'affected') continue;
    for (const adv of item.advisories) {
      const ruleId = adv.cveId ?? adv.advisoryId;
      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: ruleId,
          shortDescription: { text: adv.title.slice(0, 140) },
          fullDescription: {
            text: `${adv.title}. Sources: ${adv.sources.join(', ')}. Consensus: ${adv.consensusStatus}.${
              adv.msrcKbArticles.length > 0 ? ` Microsoft KB: ${adv.msrcKbArticles.join(', ')}.` : ''
            }`,
          },
          helpUri: resolveHelpUri(adv),
          help: {
            text: `${ruleId}: ${adv.title}. Upgrade ${item.name} to ${adv.fixedVersions.join(' or ') || 'patched release'}.${
              adv.msrcKbArticles.length > 0 ? ` Microsoft KB: ${adv.msrcKbArticles.join(', ')}.` : ''
            }`,
            markdown: [
              `### ${ruleId} — ${adv.title}`,
              '',
              `- **Severity**: ${adv.severity.toUpperCase()}${adv.cvssScore !== null ? ` (CVSS ${adv.cvssScore.toFixed(1)})` : ''}`,
              `- **CISA KEV**: ${adv.cisaKev ? 'Yes (Active Exploitation)' : 'No'}`,
              ...(adv.epssScore !== null ? [`- **EPSS**: ${(adv.epssScore * 100).toFixed(2)}%`] : []),
              ...(adv.msrcExploitability ? [`- **MSRC Exploitability**: ${adv.msrcExploitability}`] : []),
              ...(adv.msrcKbArticles.length > 0 ? [`- **Microsoft KBs**: ${adv.msrcKbArticles.join(', ')}`] : []),
              `- **Sources**: ${adv.sources.join(', ')} (${adv.consensusStatus})`,
              `- **Remediation**: ${adv.fixedVersions.length > 0 ? `Upgrade \`${item.name}\` to \`${adv.fixedVersions.join('` or `')}\`.` : 'Consult upstream vendor advisory.'}`,
            ].join('\n'),
          },
          defaultConfiguration: { level: sarifLevel(adv.severity) },
          properties: {
            precision: 'high',
            'problem.severity': sarifLevel(adv.severity),
            ...(adv.severity !== 'none' || adv.cvssScore !== null
                ? { 'security-severity': defaultSecuritySeverity(adv.severity, adv.cvssScore) } : {}),
            tags: [
              'security',
              'sbom',
              item.ecosystem,
              ...(adv.cisaKev ? ['cisa-kev'] : []),
              ...(adv.pwnWatchLive ? ['pwn-watch-live'] : []),
              ...adv.sources,
            ],
          },
        });
      }

      const fixStr =
        adv.fixedVersions.length > 0
          ? ` Upgrade ${item.name} to ${adv.fixedVersions.join(' or ')}.`
          : ' Check upstream vendor advisory for remediation.';
      const kevNote = adv.cisaKev ? ' [CISA KEV]' : '';
      const pwnNote = adv.pwnWatchLive ? ' [pwn.watch LIVE]' : '';
      const msrcNote = adv.msrcExploitability ? ` [MSRC: ${adv.msrcExploitability}]` : '';

      sarifResults.push({
        ruleId,
        level: sarifLevel(adv.severity),
        message: {
          text: `${item.purl} matched ${ruleId} (${adv.severity === 'none' ? 'UNRATED' : adv.severity.toUpperCase()}${adv.cvssScore ? ` CVSS ${adv.cvssScore}` : ''})${kevNote}${pwnNote}${msrcNote}.${fixStr}`,
        },
        partialFingerprints: {
          primaryLocationLineHash: fingerprintFor(artifactUri, item.purl, ruleId),
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: artifactUri },
              region: { startLine: 1 },
            },
            logicalLocations: [
              {
                name: item.purl,
                kind: 'package',
              },
            ],
          },
        ],
      });
    }
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        automationDetails: {
          id: `ironbark-sbom/${artifactUri}`,
        },
        tool: {
          driver: {
            name: 'Ironbark',
            semanticVersion: '0.1.0',
            informationUri: 'https://github.com/jusso-dev/ironbark',
            rules: Array.from(rulesMap.values()),
          },
        },
        invocations: [{
          executionSuccessful: result.complete,
          toolExecutionNotifications: result.complete ? [] : [{
            level: 'warning', message: { text: 'Scan incomplete. Some package checks or advisory details are unavailable.' },
          }],
        }],
        results: sarifResults,
      },
    ],
  };
}
