import { buildPurl, canonicalizePackageName } from '../sbom/purl.js';
import {
  ALL_DATABASES,
  type CorrelatedCve,
  type DatabaseId,
  type EscalationEvent,
  type IngestedSbom,
  type LiveIncident,
  type NormalizedComponent,
  type PackageAdvisory,
  type RepositoryRecord,
  type RuntimeAsset,
  type Severity,
  type SourceProvenance,
} from '../shared/types.js';
import type { IronbarkStore } from './database.js';

const NOW = '2026-11-24T06:30:00Z';

function comp(ecosystem: string, name: string, version: string): NormalizedComponent {
  return {
    purl: buildPurl({ ecosystem, name, version }),
    ecosystem,
    name,
    canonicalName: canonicalizePackageName(ecosystem, name),
    version,
    scope: 'runtime',
    relationship: 'direct',
    license: 'MIT',
  };
}

type CveSeed = Pick<CorrelatedCve, 'cveId' | 'title' | 'description' | 'severity' | 'cvssScore' | 'cvssVector' | 'epssScore' | 'epssPercentile' | 'cwes' | 'publishedAt' | 'modifiedAt'> &
  Partial<Omit<CorrelatedCve, 'sources'>> & {
    matchedSources: Array<Omit<SourceProvenance, 'status' | 'fetchedAt'>>;
    fillNotFound?: boolean;
  };

function makeCve(seed: CveSeed): CorrelatedCve {
  const matched = seed.matchedSources.map((s): SourceProvenance => ({ ...s, status: 'matched', fetchedAt: NOW }));
  const present = new Set(matched.map((s) => s.source));
  const sources: SourceProvenance[] =
    seed.fillNotFound === false
      ? matched
      : [
          ...matched,
          ...ALL_DATABASES.filter((id) => !present.has(id)).map(
            (source): SourceProvenance => ({ source, status: 'not_found', fetchedAt: NOW }),
          ),
        ];
  return {
    aliases: [],
    cisaKev: false,
    cisaKevDateAdded: null,
    cisaKevDueDate: null,
    cisaRansomwareUse: null,
    vulncheckKev: false,
    msrcExploitability: null,
    msrcSeverity: null,
    msrcImpact: null,
    msrcKbArticles: [],
    msrcFixedBuilds: [],
    ssvcDecision: 'Attend',
    publicExploitCount: 0,
    nucleiTemplateCount: 0,
    nucleiTemplates: [],
    consensusStatus: 'consensus',
    severityDisagreements: [],
    cveNow: null,
    pwnWatchIncidents: [],
    ...seed,
    sources,
  };
}

function makeAdv(
  advisoryId: string,
  cveId: string,
  source: PackageAdvisory['source'],
  ecosystem: string,
  packageName: string,
  title: string,
  severity: Severity,
  cvssScore: number,
  ranges: string[],
  fixedVersions: string[],
  publishedAt: string,
  url: string,
  aliases: string[] = [cveId],
): PackageAdvisory {
  return {
    advisoryId,
    cveId,
    aliases,
    source,
    ecosystem,
    packageName,
    canonicalName: canonicalizePackageName(ecosystem, packageName),
    title,
    severity,
    cvssScore,
    ranges,
    fixedVersions,
    malicious: false,
    publishedAt,
    url,
  };
}

interface RepoSeed {
  platform: RepositoryRecord['platform'];
  owner: string;
  name: string;
  url?: string;
  visibility?: RepositoryRecord['visibility'];
  primaryLanguage: string;
  stars: number;
  posture: Partial<RepositoryRecord['defenderPosture']>;
  riskScore: number;
  worstSeverity: Severity;
  cheapestAttackPath: string | null;
  sbomId: string;
  format: IngestedSbom['format'];
  sourceType: IngestedSbom['sourceType'];
  toolName: string;
  affectedComponentCount: number;
  kevCount?: number;
  lastScannedAt: string;
  packages: Array<[string, string, string]>;
}

interface AssetSeed {
  id: string;
  source: RuntimeAsset['source'];
  name: string;
  platform: string;
  osVersion: string;
  exposure: RuntimeAsset['exposure'];
  criticality: RuntimeAsset['criticality'];
  linkedRepoId: string;
  imageDigest?: string;
  riskScore: number;
  worstSeverity: Severity;
  kevCount?: number;
  affectedComponentCount: number;
  lastSeenAt: string;
  sbomId: string;
  packages: Array<[string, string, string]>;
}

export function seedEnterpriseDemo(store: IronbarkStore): void {
  const cves: CorrelatedCve[] = [
    makeCve({
      cveId: 'CVE-2024-35255',
      aliases: ['GHSA-m5vv-6r4h-3vj9'],
      title: 'Azure Identity Library Elevation of Privilege Vulnerability',
      description: 'An elevation of privilege vulnerability in Azure.Identity for .NET and @azure/identity for Node.js allows local/managed identity token confusion under specific credential broker flows.',
      severity: 'high',
      cvssScore: 7.8,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
      epssScore: 0.0421,
      epssPercentile: 0.892,
      msrcExploitability: 'Exploitation Less Likely',
      msrcSeverity: 'Important',
      msrcImpact: 'Elevation of Privilege',
      msrcKbArticles: ['Advisory-Azure.Identity-1.11.4'],
      msrcFixedBuilds: ['1.11.4', '4.2.1'],
      publicExploitCount: 1,
      cwes: ['CWE-287'],
      consensusStatus: 'divergent_severity',
      severityDisagreements: [
        { source: 'msrc', severity: 'high', cvssScore: 7.8 },
        { source: 'ghsa', severity: 'medium', cvssScore: 5.5 },
        { source: 'nvd', severity: 'high', cvssScore: 7.8 },
      ],
      publishedAt: '2024-06-11T17:15:00Z',
      modifiedAt: '2026-08-19T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-35255',
        exposure: 'Specific setups only',
        criticalValue: false,
        criticalReasons: [],
        fixedIn: ['1.11.4', '4.2.1'],
        fixedInByProduct: [
          { product: 'Azure.Identity (NuGet)', versions: ['1.11.4'] },
          { product: '@azure/identity (npm)', versions: ['4.2.1'] },
        ],
        ssvc: { exploitation: 'none', automatable: 'no', technicalImpact: 'total' },
        agentPrompt: 'Check NuGet Azure.Identity < 1.11.4 and npm @azure/identity < 4.2.1 across service principals.',
      },
      matchedSources: [
        { source: 'msrc', advisoryId: 'CVE-2024-35255', severity: 'high', cvssScore: 7.8, exploitability: 'Exploitation Less Likely', fixedVersions: ['1.11.4'], url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-35255' },
        { source: 'cvenow', advisoryId: 'CVE-2024-35255', severity: 'high', exposure: 'Specific setups only', fixedVersions: ['1.11.4', '4.2.1'], url: 'https://cve.now/CVE-2024-35255' },
        { source: 'ghsa', advisoryId: 'GHSA-m5vv-6r4h-3vj9', severity: 'medium', cvssScore: 5.5, fixedVersions: ['1.11.4'], url: 'https://github.com/advisories/GHSA-m5vv-6r4h-3vj9' },
        { source: 'osv', advisoryId: 'GHSA-m5vv-6r4h-3vj9', severity: 'medium', fixedVersions: ['1.11.4'], url: 'https://osv.dev/vulnerability/GHSA-m5vv-6r4h-3vj9' },
        { source: 'nvd', advisoryId: 'CVE-2024-35255', severity: 'high', cvssScore: 7.8, url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-35255' },
        { source: 'mitre-cve', advisoryId: 'CVE-2024-35255', severity: 'high', ssvcDecision: 'Attend', url: 'https://www.cve.org/CVERecord?id=CVE-2024-35255' },
        { source: 'first-epss', rawMeta: { epss: 0.0421, percentile: 0.892 } },
        { source: 'securitycontext', severity: 'high', url: 'https://securitycontext.com/cve/CVE-2024-35255' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2024-43485',
      aliases: ['GHSA-8g4q-xg66-9fp4'],
      title: '.NET and System.Text.Json Denial of Service Vulnerability',
      description: 'Microsoft .NET 8.0/6.0, PowerShell 7, Visual Studio 2022, and NuGet System.Text.Json contain an algorithmic complexity DoS vulnerability during JSON handling.',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      epssScore: 0.03078,
      epssPercentile: 0.88,
      msrcExploitability: 'Exploitation More Likely',
      msrcSeverity: 'Important',
      msrcImpact: 'Denial of Service',
      msrcKbArticles: ['KB5044281', 'Advisory-.NET-2024-Oct'],
      msrcFixedBuilds: ['8.0.5', '8.0.10', '6.0.10', '6.0.35', '7.4.6'],
      publicExploitCount: 1,
      cwes: ['CWE-407'],
      publishedAt: '2024-10-08T17:35:47Z',
      modifiedAt: '2026-08-19T16:26:46Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-43485',
        exposure: 'Default setups',
        criticalValue: false,
        criticalReasons: [],
        fixedIn: ['8.0.5', '8.0.10', '6.0.10', '6.0.35'],
        fixedInByProduct: [
          { product: 'System.Text.Json (NuGet)', versions: ['6.0.10', '8.0.5'] },
          { product: '.NET Runtime', versions: ['6.0.35', '8.0.10'] },
          { product: 'PowerShell', versions: ['7.4.6', '7.5.0'] },
        ],
        ssvc: { exploitation: 'none', automatable: 'yes', technicalImpact: 'partial' },
        agentPrompt: 'Check System.Text.Json 8.0.0..8.0.4 and 6.0.0..6.0.9 plus .NET 8.0 < 8.0.10.',
      },
      matchedSources: [
        { source: 'msrc', advisoryId: '2024-Oct', severity: 'high', kbArticles: ['KB5044281'], exploitability: 'Exploitation More Likely', fixedVersions: ['8.0.10', '8.0.5'], url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43485' },
        { source: 'cvenow', advisoryId: 'CVE-2024-43485', severity: 'high', cvssScore: 7.5, fixedVersions: ['8.0.5', '8.0.10'], url: 'https://cve.now/CVE-2024-43485' },
        { source: 'ghsa', advisoryId: 'GHSA-8g4q-xg66-9fp4', severity: 'high', cvssScore: 7.5, fixedVersions: ['8.0.5', '6.0.10'], url: 'https://github.com/advisories/GHSA-8g4q-xg66-9fp4' },
        { source: 'osv', advisoryId: 'CVE-2024-43485', severity: 'high', fixedVersions: ['8.0.5', '6.0.10'], url: 'https://osv.dev/vulnerability/CVE-2024-43485' },
        { source: 'nvd', advisoryId: 'CVE-2024-43485', severity: 'high', cvssScore: 7.5, url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-43485' },
        { source: 'mitre-cve', advisoryId: 'CVE-2024-43485', severity: 'high', ssvcDecision: 'Attend', url: 'https://www.cve.org/CVERecord?id=CVE-2024-43485' },
        { source: 'first-epss', rawMeta: { epss: 0.03078, percentile: 0.88 } },
        { source: 'securitycontext', severity: 'high', url: 'https://securitycontext.com/cve/CVE-2024-43485' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2024-21907',
      aliases: ['GHSA-5crp-9r3c-p9vr'],
      title: 'Newtonsoft.Json Improper Handling of Exceptional Conditions (DoS)',
      description: 'Newtonsoft.Json prior to 13.0.1 can throw StackOverflowException when deserializing deeply nested crafted JSON payloads.',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      epssScore: 0.142,
      epssPercentile: 0.945,
      publicExploitCount: 2,
      cwes: ['CWE-755'],
      publishedAt: '2024-01-12T00:00:00Z',
      modifiedAt: '2026-05-01T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-21907',
        exposure: 'Default setups',
        criticalValue: true,
        criticalReasons: ['epss'],
        fixedIn: ['13.0.1'],
        fixedInByProduct: [{ product: 'Newtonsoft.Json (NuGet)', versions: ['13.0.1'] }],
        ssvc: { exploitation: 'none', automatable: 'yes', technicalImpact: 'partial' },
        agentPrompt: 'Check NuGet Newtonsoft.Json < 13.0.1.',
      },
      matchedSources: [
        { source: 'cvenow', advisoryId: 'CVE-2024-21907', severity: 'high', cvssScore: 7.5, fixedVersions: ['13.0.1'], url: 'https://cve.now/CVE-2024-21907' },
        { source: 'osv', advisoryId: 'GHSA-5crp-9r3c-p9vr', severity: 'high', fixedVersions: ['13.0.1'], url: 'https://osv.dev/vulnerability/GHSA-5crp-9r3c-p9vr' },
        { source: 'ghsa', advisoryId: 'GHSA-5crp-9r3c-p9vr', severity: 'high', fixedVersions: ['13.0.1'], url: 'https://github.com/advisories/GHSA-5crp-9r3c-p9vr' },
        { source: 'nvd', advisoryId: 'CVE-2024-21907', severity: 'high', cvssScore: 7.5, url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-21907' },
        { source: 'first-epss', rawMeta: { epss: 0.142, percentile: 0.945 } },
        { source: 'securitycontext', severity: 'high', url: 'https://securitycontext.com/cve/CVE-2024-21907' },
        { source: 'mitre-cve', advisoryId: 'CVE-2024-21907', ssvcDecision: 'Attend', url: 'https://www.cve.org/CVERecord?id=CVE-2024-21907' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2024-21626',
      aliases: ['GHSA-xr7r-f8xq-vfvv'],
      title: 'runc Container Breakout via /proc/self/fd File Descriptor Leak',
      description: 'runc prior to 1.1.12 allows container breakout to the host filesystem via leaked file descriptors in WORKDIR or exec contexts.',
      severity: 'critical',
      cvssScore: 8.6,
      cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H',
      epssScore: 0.785,
      epssPercentile: 0.992,
      cisaKev: true,
      cisaKevDateAdded: '2024-02-20',
      cisaKevDueDate: '2024-03-12',
      cisaRansomwareUse: 'Unknown',
      vulncheckKev: true,
      msrcExploitability: 'Exploitation Detected',
      msrcSeverity: 'Important',
      msrcImpact: 'Elevation of Privilege',
      msrcKbArticles: ['AKS-Node-202402.1'],
      msrcFixedBuilds: ['1.1.12'],
      ssvcDecision: 'Act',
      publicExploitCount: 14,
      nucleiTemplateCount: 1,
      nucleiTemplates: [{ id: 'CVE-2024-21626', url: 'https://github.com/projectdiscovery/nuclei-templates' }],
      cwes: ['CWE-403'],
      consensusStatus: 'divergent_severity',
      severityDisagreements: [
        { source: 'cisa-kev', severity: 'critical' },
        { source: 'nvd', severity: 'high', cvssScore: 8.6 },
        { source: 'cvenow', severity: 'critical', cvssScore: 8.6 },
      ],
      publishedAt: '2024-01-31T00:00:00Z',
      modifiedAt: '2026-09-01T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-21626',
        exposure: 'Actively exploited',
        criticalValue: true,
        criticalReasons: ['kev', 'epss'],
        fixedIn: ['1.1.12'],
        fixedInByProduct: [{ product: 'opencontainers/runc', versions: ['1.1.12'] }],
        ssvc: { exploitation: 'active', automatable: 'no', technicalImpact: 'total' },
        agentPrompt: 'Check runc < 1.1.12 in AKS nodes and container runtime base images.',
      },
      pwnWatchIncidents: [
        {
          slug: 'runc-leaky-vessels-container-escape-cve-2024-21626',
          title: 'runc "Leaky Vessels" container escape CVE-2024-21626 actively exploited',
          category: 'patch',
          status: 'closed',
          severity: 'critical',
          patchStatus: 'patched',
          product: 'opencontainers/runc',
          url: 'https://pwn.watch/i/runc-leaky-vessels-container-escape-cve-2024-21626',
          updatedAt: '2024-03-01T00:00:00Z',
          tags: ['containers', 'linux', 'cisa-kev', 'privilege-escalation'],
          fixedVersions: ['1.1.12'],
        },
      ],
      matchedSources: [
        { source: 'cisa-kev', advisoryId: 'CVE-2024-21626', severity: 'critical', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
        { source: 'cvenow', advisoryId: 'CVE-2024-21626', severity: 'critical', cvssScore: 8.6, exposure: 'Actively exploited', fixedVersions: ['1.1.12'], url: 'https://cve.now/CVE-2024-21626' },
        { source: 'pwnwatch', advisoryId: 'runc-leaky-vessels-container-escape-cve-2024-21626', severity: 'critical', url: 'https://pwn.watch/i/runc-leaky-vessels-container-escape-cve-2024-21626' },
        { source: 'osv', advisoryId: 'GO-2024-2495', severity: 'high', fixedVersions: ['1.1.12'], url: 'https://osv.dev/vulnerability/GO-2024-2495' },
        { source: 'ghsa', advisoryId: 'GHSA-xr7r-f8xq-vfvv', severity: 'high', cvssScore: 8.6, fixedVersions: ['1.1.12'] },
        { source: 'nvd', advisoryId: 'CVE-2024-21626', severity: 'high', cvssScore: 8.6 },
        { source: 'mitre-cve', advisoryId: 'CVE-2024-21626', ssvcDecision: 'Act' },
        { source: 'first-epss', rawMeta: { epss: 0.785, percentile: 0.992 } },
        { source: 'securitycontext', severity: 'high', url: 'https://securitycontext.com/cve/CVE-2024-21626' },
        { source: 'msrc', advisoryId: 'AKS-Node-202402.1', severity: 'high', exploitability: 'Exploitation Detected' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2021-23337',
      aliases: ['GHSA-35jh-r3h4-6jhm'],
      title: 'Lodash Command Injection in template()',
      description: 'Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.',
      severity: 'high',
      cvssScore: 7.2,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
      epssScore: 0.2015,
      epssPercentile: 0.961,
      vulncheckKev: true,
      publicExploitCount: 8,
      nucleiTemplateCount: 1,
      nucleiTemplates: [{ id: 'CVE-2021-23337', url: 'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2021/CVE-2021-23337.yaml' }],
      cwes: ['CWE-77'],
      publishedAt: '2021-02-15T00:00:00Z',
      modifiedAt: '2026-10-23T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2021-23337',
        exposure: 'Specific setups only',
        criticalValue: true,
        criticalReasons: ['epss'],
        fixedIn: ['4.17.21'],
        fixedInByProduct: [{ product: 'lodash (npm)', versions: ['4.17.21'] }],
        ssvc: null,
        agentPrompt: 'Check npm lodash < 4.17.21 usage of _.template().',
      },
      matchedSources: [
        { source: 'securitycontext', severity: 'high', cvssScore: 7.2, url: 'https://securitycontext.com/cve/CVE-2021-23337' },
        { source: 'cvenow', severity: 'high', fixedVersions: ['4.17.21'], url: 'https://cve.now/CVE-2021-23337' },
        { source: 'osv', advisoryId: 'GHSA-35jh-r3h4-6jhm', severity: 'high', fixedVersions: ['4.17.21'] },
        { source: 'ghsa', advisoryId: 'GHSA-35jh-r3h4-6jhm', severity: 'high', fixedVersions: ['4.17.21'] },
        { source: 'nvd', severity: 'high', cvssScore: 7.2 },
        { source: 'first-epss', rawMeta: { epss: 0.2015, percentile: 0.961 } },
        { source: 'mitre-cve', advisoryId: 'CVE-2021-23337' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2024-45338',
      aliases: ['GHSA-w32m-9786-jp63', 'GO-2024-3333'],
      title: 'golang.org/x/net Non-linear Parsing of Case-insensitive Content in html/Parse',
      description: 'golang.org/x/net before v0.33.0 suffers from quadratic time complexity in HTML parser tokenization.',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      epssScore: 0.019,
      epssPercentile: 0.82,
      cwes: ['CWE-1333'],
      publishedAt: '2024-12-18T00:00:00Z',
      modifiedAt: '2026-01-10T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-45338',
        exposure: 'Default setups',
        criticalValue: false,
        criticalReasons: [],
        fixedIn: ['0.33.0'],
        fixedInByProduct: [{ product: 'golang.org/x/net', versions: ['0.33.0'] }],
        ssvc: null,
        agentPrompt: null,
      },
      matchedSources: [
        { source: 'osv', advisoryId: 'GO-2024-3333', severity: 'high', fixedVersions: ['0.33.0'] },
        { source: 'ghsa', advisoryId: 'GHSA-w32m-9786-jp63', severity: 'high', fixedVersions: ['0.33.0'] },
        { source: 'cvenow', severity: 'high', fixedVersions: ['0.33.0'] },
        { source: 'nvd', cvssScore: 7.5, severity: 'high' },
        { source: 'securitycontext', severity: 'high' },
        { source: 'first-epss', rawMeta: { epss: 0.019 } },
        { source: 'mitre-cve', ssvcDecision: 'Attend' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2024-38063',
      title: 'Windows TCP/IP Remote Code Execution Vulnerability (IPv6)',
      description: 'An unauthenticated attacker can repeatedly send crafted IPv6 packets to Windows Server 2022 / Windows 11 systems enabling RCE.',
      severity: 'critical',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      epssScore: 0.642,
      epssPercentile: 0.985,
      cisaKev: true,
      cisaKevDateAdded: '2024-08-13',
      cisaKevDueDate: '2024-09-03',
      cisaRansomwareUse: 'Unknown',
      vulncheckKev: true,
      msrcExploitability: 'Exploitation More Likely',
      msrcSeverity: 'Critical',
      msrcImpact: 'Remote Code Execution',
      msrcKbArticles: ['KB5041585', 'KB5041578'],
      msrcFixedBuilds: ['10.0.20348.2655'],
      ssvcDecision: 'Act',
      publicExploitCount: 11,
      cwes: ['CWE-190'],
      publishedAt: '2024-08-13T00:00:00Z',
      modifiedAt: '2026-06-01T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-38063',
        exposure: 'Default setups',
        criticalValue: true,
        criticalReasons: ['kev', 'epss'],
        fixedIn: ['KB5041578', '10.0.20348.2655'],
        fixedInByProduct: [{ product: 'Windows Server 2022', versions: ['10.0.20348.2655'] }],
        ssvc: { exploitation: 'poc', automatable: 'yes', technicalImpact: 'total' },
        agentPrompt: 'Verify KB5041578 (build >= 10.0.20348.2655) on all Windows Server 2022 hosts with IPv6 enabled.',
      },
      matchedSources: [
        { source: 'msrc', advisoryId: '2024-Aug', severity: 'critical', cvssScore: 9.8, kbArticles: ['KB5041578'], exploitability: 'Exploitation More Likely' },
        { source: 'cisa-kev', severity: 'critical' },
        { source: 'nvd', severity: 'critical', cvssScore: 9.8 },
        { source: 'cvenow', severity: 'critical', cvssScore: 9.8 },
        { source: 'mitre-cve', ssvcDecision: 'Act' },
        { source: 'first-epss', rawMeta: { epss: 0.642, percentile: 0.985 } },
        { source: 'securitycontext', severity: 'critical' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2026-109469',
      title: 'Microsoft Entra Device Registration Elevation of Privilege (Cloud Mitigated)',
      description: 'Authorization bypass through a user-controlled key in Microsoft Entra Device Registration (CVSS 10.0). Already mitigated in Microsoft cloud service.',
      severity: 'critical',
      cvssScore: 10.0,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
      epssScore: 0.012,
      epssPercentile: 0.72,
      msrcExploitability: 'Exploitation Unlikely',
      msrcSeverity: 'Critical',
      msrcImpact: 'Elevation of Privilege',
      msrcKbArticles: ['Cloud-Mitigated'],
      msrcFixedBuilds: ['Service-Mitigated'],
      ssvcDecision: 'Track',
      cwes: ['CWE-639'],
      publishedAt: '2026-11-05T00:00:00Z',
      modifiedAt: '2026-11-06T00:00:00Z',
      pwnWatchIncidents: [
        {
          slug: 'microsoft-entra-device-registration-eop-cve-2026-109469',
          title: 'Microsoft Entra Device Registration elevation of privilege CVE-2026-109469 (CVSS 10.0) — already mitigated in the cloud service',
          category: 'patch',
          status: 'live',
          severity: 'critical',
          patchStatus: 'patched',
          product: 'Microsoft Entra Device Registration',
          url: 'https://pwn.watch/i/microsoft-entra-device-registration-eop-cve-2026-109469',
          updatedAt: '2026-11-06T00:00:00Z',
          tags: ['microsoft', 'entra', 'auth-bypass'],
          fixedVersions: ['Mitigated in cloud service'],
        },
      ],
      fillNotFound: false,
      matchedSources: [
        { source: 'msrc', severity: 'critical', cvssScore: 10.0, url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-109469' },
        { source: 'pwnwatch', advisoryId: 'microsoft-entra-device-registration-eop-cve-2026-109469', severity: 'critical', url: 'https://pwn.watch/i/microsoft-entra-device-registration-eop-cve-2026-109469' },
        { source: 'nvd', severity: 'critical', cvssScore: 10.0 },
        { source: 'mitre-cve', severity: 'critical' },
      ],
    }),
    makeCve({
      cveId: 'CVE-2024-0056',
      aliases: ['GHSA-98g6-xh36-x2p7'],
      title: 'Microsoft.Data.SqlClient & System.Data.SqlClient Security Feature Bypass',
      description: 'SQL client libraries can fall back to unencrypted TDS connections during TLS handshake failures.',
      severity: 'high',
      cvssScore: 8.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
      epssScore: 0.025,
      epssPercentile: 0.85,
      msrcExploitability: 'Exploitation Less Likely',
      msrcSeverity: 'Important',
      msrcImpact: 'Security Feature Bypass',
      msrcKbArticles: ['Advisory-SqlClient-5.1.3'],
      msrcFixedBuilds: ['5.1.3', '4.8.6'],
      cwes: ['CWE-319'],
      publishedAt: '2024-01-09T00:00:00Z',
      modifiedAt: '2026-01-01T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2024-0056',
        exposure: 'Specific setups only',
        criticalValue: false,
        criticalReasons: [],
        fixedIn: ['5.1.3', '4.8.6'],
        fixedInByProduct: [{ product: 'Microsoft.Data.SqlClient', versions: ['5.1.3'] }],
        ssvc: null,
        agentPrompt: null,
      },
      fillNotFound: false,
      matchedSources: [
        { source: 'msrc', severity: 'high', cvssScore: 8.7, fixedVersions: ['5.1.3'] },
        { source: 'ghsa', advisoryId: 'GHSA-98g6-xh36-x2p7', severity: 'high', fixedVersions: ['5.1.3'] },
        { source: 'osv', advisoryId: 'GHSA-98g6-xh36-x2p7', severity: 'high', fixedVersions: ['5.1.3'] },
        { source: 'cvenow', severity: 'high', fixedVersions: ['5.1.3'] },
        { source: 'nvd', severity: 'high', cvssScore: 8.7 },
      ],
    }),
    makeCve({
      cveId: 'CVE-2023-44487',
      aliases: ['GHSA-qppj-fm5r-hxr3'],
      title: 'HTTP/2 Rapid Reset Attack Affecting Kestrel, Envoy, and Go net/http',
      description: 'HTTP/2 protocol stream cancellation amplification leading to server Denial of Service.',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      epssScore: 0.941,
      epssPercentile: 0.999,
      cisaKev: true,
      cisaKevDateAdded: '2023-10-10',
      cisaKevDueDate: '2023-10-31',
      cisaRansomwareUse: 'Unknown',
      vulncheckKev: true,
      msrcExploitability: 'Exploitation Detected',
      msrcSeverity: 'Important',
      msrcImpact: 'Denial of Service',
      msrcKbArticles: ['KB5031356'],
      msrcFixedBuilds: ['7.0.12', '6.0.23'],
      ssvcDecision: 'Act',
      publicExploitCount: 25,
      cwes: ['CWE-400'],
      publishedAt: '2023-10-10T00:00:00Z',
      modifiedAt: '2026-04-12T00:00:00Z',
      cveNow: {
        url: 'https://cve.now/CVE-2023-44487',
        exposure: 'Actively exploited',
        criticalValue: true,
        criticalReasons: ['kev', 'epss'],
        fixedIn: ['0.17.0', '7.0.12'],
        fixedInByProduct: [{ product: 'golang.org/x/net', versions: ['0.17.0'] }],
        ssvc: { exploitation: 'active', automatable: 'yes', technicalImpact: 'partial' },
        agentPrompt: null,
      },
      fillNotFound: false,
      matchedSources: [
        { source: 'cisa-kev', severity: 'high' },
        { source: 'msrc', severity: 'high', kbArticles: ['KB5031356'] },
        { source: 'osv', advisoryId: 'GO-2023-2102', severity: 'high', fixedVersions: ['0.17.0'] },
        { source: 'cvenow', severity: 'high', exposure: 'Actively exploited' },
        { source: 'first-epss', rawMeta: { epss: 0.941 } },
      ],
    }),
  ];

  const advisories: PackageAdvisory[] = [
    makeAdv('GHSA-m5vv-6r4h-3vj9', 'CVE-2024-35255', 'ghsa', 'nuget', 'Azure.Identity', 'Azure Identity Library Elevation of Privilege Vulnerability', 'high', 7.8, ['< 1.11.4'], ['1.11.4'], '2024-06-11T00:00:00Z', 'https://github.com/advisories/GHSA-m5vv-6r4h-3vj9'),
    makeAdv('GHSA-m5vv-6r4h-3vj9', 'CVE-2024-35255', 'ghsa', 'npm', '@azure/identity', 'Azure Identity Library Elevation of Privilege Vulnerability', 'high', 7.8, ['>= 4.0.0, < 4.2.1'], ['4.2.1'], '2024-06-11T00:00:00Z', 'https://github.com/advisories/GHSA-m5vv-6r4h-3vj9'),
    makeAdv('GHSA-8g4q-xg66-9fp4', 'CVE-2024-43485', 'msrc', 'nuget', 'System.Text.Json', '.NET System.Text.Json Denial of Service Vulnerability', 'high', 7.5, ['>= 8.0.0, < 8.0.5', '>= 6.0.0, < 6.0.10'], ['8.0.5', '6.0.10'], '2024-10-08T00:00:00Z', 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43485'),
    makeAdv('GHSA-5crp-9r3c-p9vr', 'CVE-2024-21907', 'cvenow', 'nuget', 'Newtonsoft.Json', 'Improper Handling of Exceptional Conditions in Newtonsoft.Json', 'high', 7.5, ['< 13.0.1'], ['13.0.1'], '2024-01-12T00:00:00Z', 'https://cve.now/CVE-2024-21907'),
    makeAdv('GHSA-98g6-xh36-x2p7', 'CVE-2024-0056', 'msrc', 'nuget', 'Microsoft.Data.SqlClient', 'Microsoft.Data.SqlClient Security Feature Bypass', 'high', 8.7, ['>= 5.0.0, < 5.1.3'], ['5.1.3'], '2024-01-09T00:00:00Z', 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-0056'),
    makeAdv('GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337', 'securitycontext', 'npm', 'lodash', 'Lodash Command Injection in template()', 'high', 7.2, ['< 4.17.21'], ['4.17.21'], '2021-02-15T00:00:00Z', 'https://securitycontext.com/cve/CVE-2021-23337'),
    makeAdv('GO-2024-2495', 'CVE-2024-21626', 'cisa-kev', 'golang', 'github.com/opencontainers/runc', 'runc Container Breakout via /proc/self/fd', 'critical', 8.6, ['< 1.1.12'], ['1.1.12'], '2024-01-31T00:00:00Z', 'https://cve.now/CVE-2024-21626', ['CVE-2024-21626', 'GHSA-xr7r-f8xq-vfvv']),
    makeAdv('GO-2024-3333', 'CVE-2024-45338', 'osv', 'golang', 'golang.org/x/net', 'golang.org/x/net HTML Parser Quadratic Complexity DoS', 'high', 7.5, ['< 0.33.0'], ['0.33.0'], '2024-12-18T00:00:00Z', 'https://osv.dev/vulnerability/GO-2024-3333'),
    makeAdv('GO-2023-2102', 'CVE-2023-44487', 'cisa-kev', 'golang', 'golang.org/x/net', 'HTTP/2 Rapid Reset Attack', 'high', 7.5, ['< 0.17.0'], ['0.17.0'], '2023-10-10T00:00:00Z', 'https://cve.now/CVE-2023-44487'),
    makeAdv('MSRC-CVE-2024-38063', 'CVE-2024-38063', 'msrc', 'windows', 'Windows Server 2022', 'Windows TCP/IP Remote Code Execution Vulnerability', 'critical', 9.8, ['< 10.0.20348.2655'], ['10.0.20348.2655'], '2024-08-13T00:00:00Z', 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38063', ['KB5041578']),
  ];

  const repos: RepoSeed[] = [
    {
      platform: 'github', owner: 'contoso-cloud', name: 'payments-gateway-dotnet', primaryLanguage: 'C#', stars: 42,
      posture: {
        codeScanningAlerts: 2, dependabotAlerts: 4, iacMisconfigurations: 1,
        sarifTools: [
          { toolName: 'Trivy', totalFindings: 4, critical: 0, high: 4, medium: 0, low: 0, secretFindingsCount: 0, cveIds: ['CVE-2024-43485', 'CVE-2024-35255', 'CVE-2024-21907', 'CVE-2024-0056'] },
          { toolName: 'BinSkim', totalFindings: 0, critical: 0, high: 0, medium: 0, low: 0, secretFindingsCount: 0, cveIds: [] },
        ],
      },
      riskScore: 84, worstSeverity: 'high',
      cheapestAttackPath: 'Internet-facing AKS workload aks-prod-australiaeast-01 deploys Azure.Identity@1.11.2 (CVE-2024-35255) and System.Text.Json@8.0.4 (CVE-2024-43485, MSRC Important KB5044281) in runtime scope; upgrade to 1.11.4 and 8.0.5.',
      sbomId: 'sbom-demo-payments', format: 'spdx-2.2-ms', sourceType: 'ms-sbom-tool', toolName: 'Microsoft.SBOMTool 3.0.1',
      affectedComponentCount: 4, lastScannedAt: '2026-11-24T05:10:00Z',
      packages: [
        ['nuget', 'System.Text.Json', '8.0.4'], ['nuget', 'Azure.Identity', '1.11.2'],
        ['nuget', 'Newtonsoft.Json', '12.0.3'], ['nuget', 'Microsoft.Data.SqlClient', '5.1.1'],
        ['nuget', 'Serilog.AspNetCore', '8.0.1'], ['nuget', 'Polly', '8.4.1'],
      ],
    },
    {
      platform: 'github', owner: 'contoso-cloud', name: 'aks-ingress-gateway', primaryLanguage: 'Go', stars: 19,
      posture: {
        codeScanningAlerts: 3, dependabotAlerts: 2, iacMisconfigurations: 2,
        sarifTools: [
          { toolName: 'Trivy', totalFindings: 3, critical: 1, high: 2, medium: 0, low: 0, secretFindingsCount: 0, cveIds: ['CVE-2024-21626', 'CVE-2024-45338', 'CVE-2023-44487'] },
        ],
      },
      riskScore: 95, worstSeverity: 'critical',
      cheapestAttackPath: 'Container image acrcontosoprod.azurecr.io/ingress:1.14.2 (internet-facing AKS) ships github.com/opencontainers/runc@1.1.11 (CVE-2024-21626, CISA KEV + MSRC Exploitation Detected) and golang.org/x/net@0.15.0 (CVE-2023-44487, CISA KEV).',
      sbomId: 'sbom-demo-ingress', format: 'spdx-github', sourceType: 'github-dependency-graph', toolName: 'GitHub Dependency Graph',
      affectedComponentCount: 2, kevCount: 2, lastScannedAt: '2026-11-24T05:25:00Z',
      packages: [
        ['golang', 'github.com/opencontainers/runc', '1.1.11'], ['golang', 'golang.org/x/net', '0.15.0'],
        ['golang', 'github.com/Azure/azure-sdk-for-go/sdk/azidentity', '1.8.0'], ['golang', 'go.opentelemetry.io/otel', '1.31.0'],
      ],
    },
    {
      platform: 'github', owner: 'contoso-cloud', name: 'portal-web', primaryLanguage: 'TypeScript', stars: 28,
      posture: { codeScanningAlerts: 1, dependabotAlerts: 2 },
      riskScore: 76, worstSeverity: 'high',
      cheapestAttackPath: 'Azure App Service app-contoso-portal-prod (internet-facing) runs @azure/identity@4.1.0 (CVE-2024-35255) and lodash@4.17.20 (CVE-2021-23337, public Nuclei template).',
      sbomId: 'sbom-demo-portal', format: 'spdx-github', sourceType: 'github-dependency-graph', toolName: 'GitHub Dependency Graph',
      affectedComponentCount: 2, lastScannedAt: '2026-11-24T04:50:00Z',
      packages: [
        ['npm', '@azure/identity', '4.1.0'], ['npm', 'lodash', '4.17.20'],
        ['npm', '@azure/msal-node', '2.15.0'], ['npm', 'react', '19.1.0'],
      ],
    },
    {
      platform: 'azure-devops', owner: 'contoso-secops', name: 'entra-sync-worker',
      url: 'https://dev.azure.com/contoso-secops/Identity/_git/entra-sync-worker', primaryLanguage: 'C#', stars: 11,
      posture: {
        codeScanningAlerts: 1, dependabotAlerts: 1,
        sarifTools: [{ toolName: 'CredScan', totalFindings: 0, critical: 0, high: 0, medium: 0, low: 0, secretFindingsCount: 0, cveIds: [] }],
      },
      riskScore: 68, worstSeverity: 'high',
      cheapestAttackPath: 'Azure DevOps service deployed on vm-win2022-entra-sync-01 uses System.Text.Json@8.0.2 (CVE-2024-43485); host also lacks Windows KB5041578.',
      sbomId: 'sbom-demo-entra', format: 'spdx-2.2-ms', sourceType: 'azure-devops-pipeline', toolName: 'ManifestGeneratorTask@0 (Microsoft.SBOMTool)',
      affectedComponentCount: 1, lastScannedAt: '2026-11-24T03:40:00Z',
      packages: [
        ['nuget', 'System.Text.Json', '8.0.2'], ['nuget', 'Microsoft.Graph', '5.62.0'], ['nuget', 'Azure.Identity', '1.12.1'],
      ],
    },
    {
      platform: 'github', owner: 'contoso-secops', name: 'defender-automation-func', primaryLanguage: 'C#', stars: 16,
      posture: { dependabotAlerts: 1 },
      riskScore: 42, worstSeverity: 'high',
      cheapestAttackPath: 'Internal Azure Function references Newtonsoft.Json@12.0.3 (CVE-2024-21907, cve.now critical via EPSS >= 10%); upgrade to 13.0.3.',
      sbomId: 'sbom-demo-func', format: 'nuget-lock', sourceType: 'ms-sbom-tool', toolName: 'NuGet packages.lock.json',
      affectedComponentCount: 1, lastScannedAt: '2026-11-24T02:20:00Z',
      packages: [
        ['nuget', 'Newtonsoft.Json', '12.0.3'], ['nuget', 'Azure.Identity', '1.13.0'], ['nuget', 'Microsoft.Azure.Functions.Worker', '1.23.0'],
      ],
    },
    {
      platform: 'github', owner: 'contoso-cloud', name: 'shared-observability-sdk', visibility: 'public', primaryLanguage: 'C#', stars: 93,
      posture: {},
      riskScore: 0, worstSeverity: 'none', cheapestAttackPath: null,
      sbomId: 'sbom-demo-sdk', format: 'cyclonedx', sourceType: 'github-dependency-graph', toolName: 'CycloneDX .NET',
      affectedComponentCount: 0, lastScannedAt: '2026-11-24T01:15:00Z',
      packages: [
        ['nuget', 'System.Text.Json', '8.0.5'], ['nuget', 'Azure.Identity', '1.13.0'], ['nuget', 'OpenTelemetry', '1.9.0'],
      ],
    },
  ];

  const assets: AssetSeed[] = [
    {
      id: 'defender-cloud:aks-prod-australiaeast-01', source: 'aks', name: 'aks-prod-australiaeast-01',
      platform: 'Azure Kubernetes Service (Mariner/Linux)', osVersion: 'CBL-Mariner 2.0',
      exposure: 'internet-facing', criticality: 'critical', linkedRepoId: 'github:contoso-cloud/aks-ingress-gateway',
      imageDigest: 'sha256:9f2a4b018c7d...', riskScore: 96, worstSeverity: 'critical', kevCount: 2, affectedComponentCount: 4,
      lastSeenAt: '2026-11-24T06:15:00Z', sbomId: 'sbom-demo-asset-aks',
      packages: [
        ['golang', 'github.com/opencontainers/runc', '1.1.11'], ['golang', 'golang.org/x/net', '0.15.0'],
        ['nuget', 'System.Text.Json', '8.0.4'], ['nuget', 'Azure.Identity', '1.11.2'],
      ],
    },
    {
      id: 'defender-xdr:vm-win2022-entra-sync-01', source: 'defender-xdr', name: 'vm-win2022-entra-sync-01.contoso.internal',
      platform: 'Windows Server 2022 Datacenter', osVersion: '10.0.20348.2582',
      exposure: 'internal', criticality: 'high', linkedRepoId: 'azure-devops:contoso-secops/entra-sync-worker',
      riskScore: 91, worstSeverity: 'critical', kevCount: 1, affectedComponentCount: 2,
      lastSeenAt: '2026-11-24T06:05:00Z', sbomId: 'sbom-demo-asset-win',
      packages: [
        ['windows', 'Windows Server 2022', '10.0.20348.2582'], ['nuget', 'System.Text.Json', '8.0.2'], ['nuget', 'Azure.Identity', '1.12.1'],
      ],
    },
    {
      id: 'defender-cloud:app-contoso-portal-prod', source: 'app-service', name: 'app-contoso-portal-prod',
      platform: 'Azure App Service (Linux Node 22)', osVersion: 'Node 22 LTS',
      exposure: 'internet-facing', criticality: 'high', linkedRepoId: 'github:contoso-cloud/portal-web',
      riskScore: 78, worstSeverity: 'high', affectedComponentCount: 2,
      lastSeenAt: '2026-11-24T05:55:00Z', sbomId: 'sbom-demo-asset-portal',
      packages: [['npm', '@azure/identity', '4.1.0'], ['npm', 'lodash', '4.17.20'], ['npm', '@azure/msal-node', '2.15.0']],
    },
    {
      id: 'defender-cloud:acr-ingress-1.14.2', source: 'acr', name: 'acrcontosoprod.azurecr.io/ingress:1.14.2',
      platform: 'Azure Container Registry OCI Image', osVersion: 'distroless',
      exposure: 'internet-facing', criticality: 'critical', linkedRepoId: 'github:contoso-cloud/aks-ingress-gateway',
      imageDigest: 'sha256:6b71ee3981c4...', riskScore: 95, worstSeverity: 'critical', kevCount: 2, affectedComponentCount: 2,
      lastSeenAt: '2026-11-24T05:50:00Z', sbomId: 'sbom-demo-asset-acr',
      packages: [['golang', 'github.com/opencontainers/runc', '1.1.11'], ['golang', 'golang.org/x/net', '0.15.0']],
    },
    {
      id: 'defender-cloud:func-defender-automation-aue', source: 'defender-cloud', name: 'func-defender-automation-aue',
      platform: 'Azure Functions (.NET 8 Isolated)', osVersion: '.NET 8.0.10',
      exposure: 'internal', criticality: 'medium', linkedRepoId: 'github:contoso-secops/defender-automation-func',
      riskScore: 44, worstSeverity: 'high', affectedComponentCount: 1,
      lastSeenAt: '2026-11-24T05:45:00Z', sbomId: 'sbom-demo-asset-func',
      packages: [['nuget', 'Newtonsoft.Json', '12.0.3'], ['nuget', 'Azure.Identity', '1.13.0']],
    },
  ];

  const incidents: LiveIncident[] = [
    {
      id: 'pwnwatch:microsoft-entra-device-registration-eop-cve-2026-109469',
      source: 'pwnwatch',
      slug: 'microsoft-entra-device-registration-eop-cve-2026-109469',
      title: 'Microsoft Entra Device Registration elevation of privilege CVE-2026-109469 (CVSS 10.0) — already mitigated in the cloud service',
      category: 'patch', status: 'live', severity: 'critical', patchStatus: 'patched',
      product: 'Microsoft Entra Device Registration', cveIds: ['CVE-2026-109469'],
      tags: ['microsoft', 'entra', 'auth-bypass'], stacks: ['microsoft'],
      affectedVersions: ['Microsoft Entra Device Registration before Microsoft cloud mitigation'],
      fixedVersions: ['Mitigated in Microsoft Entra cloud service (no customer patch required)'],
      summary: 'Authorization bypass through a user-controlled key in Microsoft Entra Device Registration rated CVSS 3.1 10.0 by Microsoft. Mitigated in the cloud service.',
      url: 'https://pwn.watch/i/microsoft-entra-device-registration-eop-cve-2026-109469',
      startedAt: '2026-11-05', updatedAt: '2026-11-06T00:00:00Z',
      timeline: [{ date: '2026-11-05', title: 'Microsoft publishes CVE-2026-109469 (CVSS 10.0), confirming cloud-side mitigation.', sourceUrl: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-109469' }],
      agentBrief: 'Confirm Entra conditional access device-registration logs; no customer binary update needed.',
    },
    {
      id: 'pwnwatch:runc-leaky-vessels-container-escape-cve-2024-21626',
      source: 'pwnwatch',
      slug: 'runc-leaky-vessels-container-escape-cve-2024-21626',
      title: 'runc "Leaky Vessels" container escape CVE-2024-21626 — CISA KEV active exploitation',
      category: 'patch', status: 'live', severity: 'critical', patchStatus: 'patched',
      product: 'opencontainers/runc', cveIds: ['CVE-2024-21626'],
      tags: ['containers', 'linux', 'cisa-kev', 'privilege-escalation'], stacks: ['go', 'docker'],
      affectedVersions: ['runc <= 1.1.11'], fixedVersions: ['1.1.12'],
      summary: 'Leaked internal file descriptor in runc enables host filesystem escape from container workloads. Confirmed on CISA KEV.',
      url: 'https://pwn.watch/i/runc-leaky-vessels-container-escape-cve-2024-21626',
      startedAt: '2024-01-31', updatedAt: '2026-11-20T00:00:00Z',
      agentBrief: 'Upgrade github.com/opencontainers/runc >= 1.1.12 and cycle AKS node pools.',
    },
    {
      id: 'cvenow:SZB-2026-MSDOTNET-DEMO',
      source: 'cvenow',
      slug: 'SZB-2026-MSDOTNET-DEMO',
      title: 'Early Warning: Elevated Exploitation Signals on System.Text.Json & Newtonsoft.Json Deserialization Targets',
      category: 'patch', status: 'corroborated', severity: 'high', patchStatus: 'partial',
      product: '.NET Ecosystem (System.Text.Json / Newtonsoft.Json)', cveIds: ['CVE-2024-43485', 'CVE-2024-21907'],
      tags: ['microsoft', 'dotnet', 'nuget'], stacks: ['nuget'],
      affectedVersions: ['System.Text.Json < 8.0.5', 'Newtonsoft.Json < 13.0.1'],
      fixedVersions: ['8.0.5', '13.0.1'],
      summary: 'cve.now early warning highlights active automated scanning against unpatched .NET JSON serialization endpoints.',
      url: 'https://cve.now/early-warnings',
      startedAt: '2026-11-22', updatedAt: '2026-11-23T18:00:00Z',
      agentBrief: 'Audit System.Text.Json < 8.0.5 and Newtonsoft.Json < 13.0.1 across NuGet lockfiles.',
    },
  ];

  const escalations: Array<{
    id: string;
    cveId: string;
    kind: EscalationEvent['kind'];
    title: string;
    severity: Severity;
    source: DatabaseId;
    occurredAt: string;
    url: string;
  }> = [
    { id: 'esc-cve-2024-21626-kev', cveId: 'CVE-2024-21626', kind: 'cisa_kev_added', title: 'CISA KEV & MSRC Exploitation Detected on runc (AKS Ingress & ACR Image)', severity: 'critical', source: 'cisa-kev', occurredAt: '2026-11-23T14:20:00Z', url: 'https://cve.now/CVE-2024-21626' },
    { id: 'esc-cve-2024-43485-msrc', cveId: 'CVE-2024-43485', kind: 'msrc_exploitation_detected', title: 'MSRC KB5044281: .NET System.Text.Json DoS Exploitation More Likely', severity: 'high', source: 'msrc', occurredAt: '2026-11-22T09:00:00Z', url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43485' },
    { id: 'esc-cve-2024-21907-cvenow', cveId: 'CVE-2024-21907', kind: 'raised_to_critical', title: 'cve.now elevated Newtonsoft.Json CVE-2024-21907 (EPSS >= 10% + CVSS >= 7.0)', severity: 'high', source: 'cvenow', occurredAt: '2026-11-21T16:30:00Z', url: 'https://cve.now/CVE-2024-21907' },
    { id: 'esc-cve-2026-109469-pwnwatch', cveId: 'CVE-2026-109469', kind: 'pwnwatch_live_incident', title: 'pwn.watch: Microsoft Entra Device Registration EoP (CVSS 10.0, cloud mitigated)', severity: 'critical', source: 'pwnwatch', occurredAt: '2026-11-20T11:00:00Z', url: 'https://pwn.watch/i/microsoft-entra-device-registration-eop-cve-2026-109469' },
    { id: 'esc-cve-2024-38063-msrc', cveId: 'CVE-2024-38063', kind: 'cisa_kev_added', title: 'Windows Server 2022 IPv6 RCE missing KB5041578 on vm-win2022-entra-sync-01', severity: 'critical', source: 'msrc', occurredAt: '2026-11-19T08:00:00Z', url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38063' },
  ];

  store.transaction(() => {
    for (const cve of cves) store.upsertCve(cve);
    for (const adv of advisories) store.upsertPackageAdvisory(adv);
    for (const r of repos) {
      const fullName = `${r.owner}/${r.name}`;
      const id = `${r.platform}:${fullName}`;
      const components = r.packages.map(([eco, pkg, ver]) => comp(eco, pkg, ver));
      const repo: RepositoryRecord = {
        id,
        platform: r.platform,
        owner: r.owner,
        name: r.name,
        fullName,
        url: r.url ?? `https://github.com/${fullName}`,
        defaultBranch: 'main',
        visibility: r.visibility ?? 'private',
        primaryLanguage: r.primaryLanguage,
        stars: r.stars,
        defenderPosture: {
          connectorConfigured: true,
          msdoEnabled: true,
          codeScanningAlerts: 0,
          secretScanningAlerts: 0,
          dependabotAlerts: 0,
          iacMisconfigurations: 0,
          sarifTools: [],
          ...r.posture,
        },
        riskScore: r.riskScore,
        worstSeverity: r.worstSeverity,
        cheapestAttackPath: r.cheapestAttackPath,
        latestSbomId: r.sbomId,
        componentCount: components.length,
        affectedComponentCount: r.affectedComponentCount,
        kevCount: r.kevCount ?? 0,
        lastScannedAt: r.lastScannedAt,
        syntheticDemo: true,
      };
      store.upsertRepository(repo);
      store.insertSbom(
        {
          id: r.sbomId,
          repoId: id,
          assetId: null,
          sourceType: r.sourceType,
          format: r.format,
          toolName: r.toolName,
          documentName: fullName,
          componentCount: components.length,
          affectedCount: r.affectedComponentCount,
          kevCount: r.kevCount ?? 0,
          worstSeverity: r.worstSeverity,
          ingestedAt: r.lastScannedAt,
        },
        components,
      );
    }
    for (const a of assets) {
      const components = a.packages.map(([eco, pkg, ver]) => comp(eco, pkg, ver));
      const asset: RuntimeAsset = {
        id: a.id,
        source: a.source,
        name: a.name,
        platform: a.platform,
        osVersion: a.osVersion,
        exposure: a.exposure,
        criticality: a.criticality,
        linkedRepoId: a.linkedRepoId,
        imageDigest: a.imageDigest ?? null,
        riskScore: a.riskScore,
        worstSeverity: a.worstSeverity,
        kevCount: a.kevCount ?? 0,
        componentCount: components.length,
        affectedComponentCount: a.affectedComponentCount,
        lastSeenAt: a.lastSeenAt,
        syntheticDemo: true,
      };
      store.upsertRuntimeAsset(asset);
      store.insertSbom(
        {
          id: a.sbomId,
          repoId: a.linkedRepoId,
          assetId: a.id,
          sourceType: 'defender-mdvm',
          format: 'defender-mdvm',
          toolName: 'Microsoft Defender Vulnerability Management',
          documentName: a.name,
          componentCount: components.length,
          affectedCount: a.affectedComponentCount,
          kevCount: a.kevCount ?? 0,
          worstSeverity: a.worstSeverity,
          ingestedAt: a.lastSeenAt,
        },
        components,
      );
    }
    for (const inc of incidents) store.upsertIncident(inc);
    for (const esc of escalations) store.insertEscalation(esc);
  });
}
