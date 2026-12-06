import crypto from 'node:crypto';
import { APP_VERSION, type Severity, type StackAdvisoryMatch, type StackEvaluationResult } from '../types.js';

const DEFAULT_CVSS_BY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '7.8',
  medium: '5.5',
  low: '3.1',
  none: '1.0',
};

function defaultSecuritySeverity(sev: Severity, cvss: number | null): string {
  return cvss !== null && !Number.isNaN(cvss) ? cvss.toFixed(1) : DEFAULT_CVSS_BY_SEVERITY[sev];
}

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  return sev === 'medium' ? 'warning' : 'note';
}

function resolveHelpUri(adv: StackAdvisoryMatch): string | undefined {
  if (adv.cveId) {
    return adv.sources.includes('msrc')
      ? `https://msrc.microsoft.com/update-guide/vulnerability/${adv.cveId}`
      : `https://nvd.nist.gov/vuln/detail/${adv.cveId}`;
  }
  if (/^GHSA-/i.test(adv.advisoryId)) return `https://github.com/advisories/${adv.advisoryId}`;
  return adv.advisoryId ? `https://osv.dev/vulnerability/${encodeURIComponent(adv.advisoryId)}` : undefined;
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
      const level = sarifLevel(adv.severity);
      if (!rulesMap.has(ruleId)) {
        const kbSuffix = adv.msrcKbArticles.length > 0 ? ` Microsoft KB: ${adv.msrcKbArticles.join(', ')}.` : '';
        rulesMap.set(ruleId, {
          id: ruleId,
          name: ruleId,
          shortDescription: { text: adv.title.slice(0, 140) },
          fullDescription: {
            text: `${adv.title}. Sources: ${adv.sources.join(', ')}. Consensus: ${adv.consensusStatus}.${kbSuffix}`,
          },
          helpUri: resolveHelpUri(adv),
          help: {
            text: `${ruleId}: ${adv.title}. Upgrade ${item.name} to ${adv.fixedVersions.join(' or ') || 'patched release'}.${kbSuffix}`,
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
          defaultConfiguration: { level },
          properties: {
            precision: 'high',
            'problem.severity': level,
            ...(adv.severity !== 'none' || adv.cvssScore !== null
              ? { 'security-severity': defaultSecuritySeverity(adv.severity, adv.cvssScore) }
              : {}),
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

      const tags = [
        adv.cisaKev ? ' [CISA KEV]' : '',
        adv.pwnWatchLive ? ' [pwn.watch LIVE]' : '',
        adv.msrcExploitability ? ` [MSRC: ${adv.msrcExploitability}]` : '',
      ].join('');
      const fixStr =
        adv.fixedVersions.length > 0
          ? ` Upgrade ${item.name} to ${adv.fixedVersions.join(' or ')}.`
          : ' Check upstream vendor advisory for remediation.';

      sarifResults.push({
        ruleId,
        level,
        message: {
          text: `${item.purl} matched ${ruleId} (${adv.severity === 'none' ? 'UNRATED' : adv.severity.toUpperCase()}${adv.cvssScore ? ` CVSS ${adv.cvssScore}` : ''})${tags}.${fixStr}`,
        },
        partialFingerprints: {
          primaryLocationLineHash: fingerprintFor(artifactUri, item.purl, ruleId),
        },
        locations: [
          {
            physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: 1 } },
            logicalLocations: [{ name: item.purl, kind: 'package' }],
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
        automationDetails: { id: `ironbark-sbom/${artifactUri}` },
        tool: {
          driver: {
            name: 'Ironbark',
            semanticVersion: APP_VERSION,
            informationUri: 'https://github.com/jusso-dev/ironbark',
            rules: Array.from(rulesMap.values()),
          },
        },
        invocations: [
          {
            executionSuccessful: result.complete,
            toolExecutionNotifications: result.complete
              ? []
              : [
                  {
                    level: 'warning',
                    message: { text: 'Scan incomplete. Some package checks or advisory details are unavailable.' },
                  },
                ],
          },
        ],
        results: sarifResults,
      },
    ],
  };
}
