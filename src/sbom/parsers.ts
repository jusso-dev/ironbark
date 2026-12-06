import { severityFromCvss } from '../cve/risk.js';
import {
  extractCveIds,
  type ComponentRelationship,
  type ComponentScope,
  type EmbeddedVexStatement,
  type MsdoToolSummary,
  type NormalizedComponent,
  type ParsedSbomInput,
  type SarifFindingSummary,
  type SbomFormat,
} from '../types.js';
import { buildPurl, canonicalizePackageName, normalizeEcosystem, parsePurl, parseStackToken } from './purl.js';

interface ComponentInput {
  purl?: string;
  cpe?: string;
  ecosystem: string;
  namespace?: string;
  name: string;
  version: string;
  scope?: ComponentScope;
  relationship?: ComponentRelationship;
  license?: string;
  hashes?: Record<string, string>;
}

function makeComponent(input: ComponentInput, allowEmptyVersion = false): NormalizedComponent | null {
  const eco = normalizeEcosystem(input.ecosystem);
  const name = input.name.trim();
  const version = input.version.trim();
  if (!name || (!version && !allowEmptyVersion)) return null;

  const purl =
    input.purl && input.purl.startsWith('pkg:')
      ? input.purl
      : buildPurl({ ecosystem: eco, namespace: input.namespace, name, version });

  const displayName =
    eco === 'maven' && input.namespace && !name.includes(':') ? `${input.namespace}:${name}` : name;

  return {
    purl,
    cpe: input.cpe,
    ecosystem: eco,
    namespace: input.namespace,
    name: displayName,
    canonicalName: canonicalizePackageName(eco, name, input.namespace),
    version,
    scope: input.scope ?? 'runtime',
    relationship: input.relationship ?? 'unknown',
    license: input.license,
    hashes: input.hashes && Object.keys(input.hashes).length > 0 ? input.hashes : undefined,
  };
}

function dedupeComponents(components: NormalizedComponent[]): NormalizedComponent[] {
  const map = new Map<string, NormalizedComponent>();
  for (const comp of components) {
    const key = `${comp.ecosystem}:${comp.canonicalName}@${comp.version}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, comp);
      continue;
    }
    if (existing.relationship !== 'direct' && comp.relationship === 'direct') existing.relationship = 'direct';
    if (
      (existing.scope === 'unknown' && comp.scope !== 'unknown') ||
      (existing.scope === 'development' && comp.scope === 'runtime')
    ) {
      existing.scope = comp.scope;
    }
    if (!existing.cpe && comp.cpe) existing.cpe = comp.cpe;
    if (!existing.license && comp.license) existing.license = comp.license;
    if (comp.hashes) existing.hashes = { ...(existing.hashes ?? {}), ...comp.hashes };
  }
  return Array.from(map.values());
}

function createCollector() {
  const items: NormalizedComponent[] = [];
  return {
    add(input: ComponentInput) {
      const comp = makeComponent(input);
      if (comp) items.push(comp);
    },
    finish(
      format: SbomFormat,
      meta: {
        toolName?: string;
        documentName?: string;
        createdAt?: string;
        vexStatements?: EmbeddedVexStatement[];
        warnings?: string[];
      } = {},
    ): ParsedSbomInput {
      return {
        format,
        toolName: meta.toolName,
        documentName: meta.documentName,
        createdAt: meta.createdAt,
        components: dedupeComponents(items),
        vexStatements: meta.vexStatements ?? [],
        warnings: meta.warnings ?? [],
      };
    },
  };
}

function addSriHash(hashes: Record<string, string>, raw: string, defaultAlg: string): void {
  const dash = raw.indexOf('-');
  hashes[dash > 0 ? raw.slice(0, dash).toLowerCase() : defaultAlg] = raw;
}

function extractObjectHashes(list: unknown, algKey: string, valKey: string): Record<string, string> {
  const hashes: Record<string, string> = {};
  if (!Array.isArray(list)) return hashes;
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const alg = typeof obj[algKey] === 'string' ? (obj[algKey] as string).trim().toLowerCase() : '';
    const val = typeof obj[valKey] === 'string' ? (obj[valKey] as string).trim() : '';
    if (alg && val) hashes[alg] = val;
  }
  return hashes;
}

export class InvalidInventory extends Error {}

export function parseStackTokens(
  tokens: string[],
  opts?: { requireVersion?: boolean; dedupe?: boolean },
): NormalizedComponent[] {
  const requireVersion = opts?.requireVersion ?? false;
  const components: NormalizedComponent[] = [];
  for (const raw of tokens) {
    const parsed = parseStackToken(raw);
    if (!parsed || (requireVersion && !parsed.version)) {
      throw new InvalidInventory(`Invalid stack token: ${raw}`);
    }
    const comp = makeComponent(
      {
        purl: parsed.purl,
        cpe: parsed.qualifiers.cpe,
        ecosystem: parsed.ecosystem,
        namespace: parsed.namespace,
        name: parsed.name,
        version: parsed.version,
        scope: 'runtime',
        relationship: 'direct',
      },
      !requireVersion,
    );
    if (comp) components.push(comp);
  }
  return opts?.dedupe === false ? components : dedupeComponents(components);
}

export function parseSbomOrLockfile(content: string, filename = ''): ParsedSbomInput {
  const trimmed = content.trim();
  const lowerName = filename.toLowerCase();
  if (!trimmed) throw new InvalidInventory('Empty inventory input');

  // JSON formats first
  if (
    trimmed.startsWith('{') ||
    (trimmed.startsWith('[') && !trimmed.startsWith('[[package]]') && !lowerName.endsWith('cargo.lock'))
  ) {
    try {
      const rawJson = JSON.parse(trimmed) as Record<string, unknown>;
      if (rawJson && typeof rawJson === 'object' && 'sbom' in rawJson && rawJson.sbom && typeof rawJson.sbom === 'object') {
        const inner = rawJson.sbom as Record<string, unknown>;
        if (typeof inner.spdxVersion === 'string') {
          if (!Array.isArray(inner.packages)) throw new InvalidInventory('Expected SPDX packages array');
          return parseSpdxJson(inner, true);
        }
      }
      if (typeof rawJson.spdxVersion === 'string') {
        if (!Array.isArray(rawJson.packages)) throw new InvalidInventory('Expected SPDX packages array');
        return parseSpdxJson(rawJson, false);
      }
      if (rawJson.bomFormat === 'CycloneDX') {
        if (rawJson.components !== undefined && !Array.isArray(rawJson.components)) {
          throw new InvalidInventory('Expected CycloneDX components array');
        }
        return parseCycloneDxJson(rawJson);
      }
      if (typeof rawJson.version === 'number' && rawJson.dependencies && typeof rawJson.dependencies === 'object') {
        return parseNugetPackagesLock(rawJson);
      }
      if (rawJson.runtimeTarget && rawJson.libraries && typeof rawJson.libraries === 'object') {
        return parseDotNetDepsJson(rawJson);
      }
      if (
        ('lockfileVersion' in rawJson && ('packages' in rawJson || 'dependencies' in rawJson)) ||
        lowerName.endsWith('package-lock.json') ||
        lowerName.endsWith('npm-shrinkwrap.json')
      ) {
        if (!Number.isInteger(rawJson.lockfileVersion)) throw new InvalidInventory('Expected npm lockfileVersion');
        return parsePackageLockJson(rawJson);
      }
      throw new InvalidInventory('Unrecognized inventory JSON');
    } catch (error) {
      if (error instanceof InvalidInventory) throw error;
      throw new InvalidInventory('Malformed inventory JSON');
    }
  }

  if (/\.(spdx|cdx)\.json$|(?:package-lock|packages\.lock|npm-shrinkwrap)\.json$/.test(lowerName)) {
    throw new InvalidInventory('Expected a JSON inventory');
  }

  if (
    trimmed.startsWith('<') ||
    lowerName.endsWith('.csproj') ||
    lowerName.endsWith('.fsproj') ||
    lowerName.endsWith('.vbproj') ||
    lowerName.endsWith('directory.packages.props')
  ) {
    const parsedDotNet = parseDotNetXml(trimmed, lowerName.includes('packages.props') ? 'dotnet-props' : 'dotnet-csproj');
    if (parsedDotNet.components.length > 0 || trimmed.includes('<Project')) return parsedDotNet;
  }

  if (lowerName.endsWith('pnpm-lock.yaml') || /^lockfileVersion:\s*['"]?\d/m.test(trimmed)) return parsePnpmLock(trimmed);
  if (
    lowerName.endsWith('yarn.lock') ||
    trimmed.includes('# yarn lockfile v1') ||
    (/^__metadata:\s*$/m.test(trimmed) && /\bresolution:\s*"/m.test(trimmed))
  ) {
    return parseYarnLock(trimmed);
  }
  if (lowerName.endsWith('cargo.lock') || /\[\[package\]\]\s*\nname\s*=/.test(trimmed)) return parseCargoLock(trimmed);
  if (lowerName.endsWith('go.mod') || /^module\s+\S+/m.test(trimmed)) return parseGoMod(trimmed);
  if (
    lowerName.endsWith('requirements.txt') ||
    (lowerName.endsWith('.txt') && /^[A-Za-z0-9_.-]+==[A-Za-z0-9_.+-]+/m.test(trimmed))
  ) {
    return parseRequirementsTxt(trimmed);
  }

  const tokens = trimmed
    .split(/[\r\n,]+/)
    .map((line) => line.replace(/#.*$/, '').trim())
    .filter(Boolean);
  if (tokens.length === 0) throw new InvalidInventory('Unrecognized or unversioned stack entry');
  return {
    format: 'stack-list',
    components: parseStackTokens(tokens, { requireVersion: true }),
    vexStatements: [],
    warnings: [],
  };
}

function parseSpdxJson(doc: Record<string, unknown>, fromGithubEnvelope: boolean): ParsedSbomInput {
  const creationInfo = (doc.creationInfo ?? {}) as Record<string, unknown>;
  const creators = Array.isArray(creationInfo.creators)
    ? creationInfo.creators.filter((c): c is string => typeof c === 'string')
    : [];
  const msToolCreator = creators.find((c) => /Microsoft\.SBOMTool|sbom-tool/i.test(c));
  const toolCreator = msToolCreator ?? creators.find((c) => c.startsWith('Tool:')) ?? creators[0];
  const toolName = toolCreator?.replace(/^Tool:\s*/i, '').trim();
  const format: SbomFormat = fromGithubEnvelope ? 'spdx-github' : msToolCreator ? 'spdx-2.2-ms' : 'spdx-2.3';

  const documentDescribes = new Set<string>(
    Array.isArray(doc.documentDescribes) ? doc.documentDescribes.filter((x): x is string => typeof x === 'string') : [],
  );

  const relationships = Array.isArray(doc.relationships) ? doc.relationships : [];
  const parsedRels: Array<{ elem: string; related: string; type: string }> = [];
  for (const rel of relationships) {
    if (!rel || typeof rel !== 'object') continue;
    const r = rel as Record<string, unknown>;
    const elem = typeof r.spdxElementId === 'string' ? r.spdxElementId : '';
    const related = typeof r.relatedSpdxElement === 'string' ? r.relatedSpdxElement : '';
    const type = typeof r.relationshipType === 'string' ? r.relationshipType : '';
    if (elem === 'SPDXRef-DOCUMENT' && type === 'DESCRIBES' && related) {
      documentDescribes.add(related);
    } else if (elem && related && type) {
      parsedRels.push({ elem, related, type });
    }
  }

  const directIds = new Set<string>();
  const transitiveIds = new Set<string>();
  for (const { elem, related, type } of parsedRels) {
    if (documentDescribes.has(elem) && (type === 'DEPENDS_ON' || type === 'CONTAINS')) directIds.add(related);
    else if (documentDescribes.has(related) && type === 'DEPENDENCY_OF') directIds.add(elem);
    else if (type === 'DEPENDS_ON') transitiveIds.add(related);
    else if (type === 'DEPENDENCY_OF') transitiveIds.add(elem);
  }

  const collector = createCollector();
  for (const pkgObj of Array.isArray(doc.packages) ? doc.packages : []) {
    if (!pkgObj || typeof pkgObj !== 'object' || Array.isArray(pkgObj)) {
      throw new InvalidInventory('Expected SPDX package object');
    }
    const pkg = pkgObj as Record<string, unknown>;
    const spdxId = typeof pkg.SPDXID === 'string' ? pkg.SPDXID : '';
    const pkgName = typeof pkg.name === 'string' ? pkg.name : '';
    const versionInfo = typeof pkg.versionInfo === 'string' ? pkg.versionInfo : '';
    const license =
      typeof pkg.licenseConcluded === 'string' && pkg.licenseConcluded !== 'NOASSERTION'
        ? pkg.licenseConcluded
        : typeof pkg.licenseDeclared === 'string' && pkg.licenseDeclared !== 'NOASSERTION'
          ? pkg.licenseDeclared
          : undefined;

    let purlStr: string | undefined;
    let cpeStr: string | undefined;
    for (const refObj of Array.isArray(pkg.externalRefs) ? pkg.externalRefs : []) {
      if (!refObj || typeof refObj !== 'object') continue;
      const ref = refObj as Record<string, unknown>;
      const refType = typeof ref.referenceType === 'string' ? ref.referenceType : '';
      const locator = typeof ref.referenceLocator === 'string' ? ref.referenceLocator : '';
      if (refType === 'purl' && locator.startsWith('pkg:')) purlStr = locator;
      else if ((refType === 'cpe23Type' || refType === 'cpe22Type') && locator.startsWith('cpe:')) cpeStr = locator;
    }

    if (documentDescribes.has(spdxId) && !purlStr) continue;

    const hashes = extractObjectHashes(pkg.checksums, 'algorithm', 'checksumValue');
    const rel: ComponentRelationship = directIds.has(spdxId) ? 'direct' : transitiveIds.has(spdxId) ? 'transitive' : 'unknown';

    if (purlStr) {
      const parsed = parsePurl(purlStr);
      if (parsed && (parsed.version || versionInfo)) {
        collector.add({
          purl: parsed.version ? purlStr : undefined,
          cpe: cpeStr,
          ecosystem: parsed.ecosystem,
          namespace: parsed.namespace,
          name: parsed.name,
          version: parsed.version || versionInfo,
          scope: 'runtime',
          relationship: rel,
          license,
          hashes,
        });
        continue;
      }
    }

    if (!pkgName) throw new InvalidInventory('SPDX package is missing its name');
    const colonPrefix = pkgName.match(/^([a-zA-Z0-9._-]+):(.+)$/);
    const version = versionInfo && versionInfo !== 'NOASSERTION' ? versionInfo : '0.0.0';
    collector.add({
      cpe: cpeStr,
      ecosystem: colonPrefix ? colonPrefix[1]! : cpeStr ? (cpeStr.includes(':microsoft:') ? 'windows' : 'cpe') : 'generic',
      name: colonPrefix ? colonPrefix[2]! : pkgName,
      version,
      scope: 'runtime',
      relationship: rel,
      license,
      hashes,
    });
  }

  return collector.finish(format, {
    toolName,
    documentName: typeof doc.name === 'string' ? doc.name : undefined,
    createdAt: typeof creationInfo.created === 'string' ? creationInfo.created : undefined,
  });
}

function parseCycloneDxJson(doc: Record<string, unknown>): ParsedSbomInput {
  const meta = (doc.metadata ?? {}) as Record<string, unknown>;
  const metaTools = meta.tools as unknown;
  let toolName: string | undefined;
  if (Array.isArray(metaTools) && metaTools[0] && typeof metaTools[0] === 'object') {
    toolName = typeof (metaTools[0] as Record<string, unknown>).name === 'string' ? ((metaTools[0] as Record<string, unknown>).name as string) : undefined;
  } else if (metaTools && typeof metaTools === 'object') {
    const comps = (metaTools as Record<string, unknown>).components;
    if (Array.isArray(comps) && comps[0] && typeof comps[0] === 'object') {
      toolName = typeof (comps[0] as Record<string, unknown>).name === 'string' ? ((comps[0] as Record<string, unknown>).name as string) : undefined;
    }
  }

  const rootComponent = (meta.component ?? {}) as Record<string, unknown>;
  const rootRef = typeof rootComponent['bom-ref'] === 'string' ? rootComponent['bom-ref'] : undefined;
  const directRefs = new Set<string>();
  for (const depObj of Array.isArray(doc.dependencies) ? doc.dependencies : []) {
    if (!depObj || typeof depObj !== 'object') continue;
    const d = depObj as Record<string, unknown>;
    if (rootRef && d.ref === rootRef && Array.isArray(d.dependsOn)) {
      for (const child of d.dependsOn) if (typeof child === 'string') directRefs.add(child);
    }
  }

  const collector = createCollector();
  const visitComponent = (obj: unknown) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new InvalidInventory('Expected CycloneDX component object');
    }
    const c = obj as Record<string, unknown>;
    const bomRef = typeof c['bom-ref'] === 'string' ? c['bom-ref'] : '';
    const purlStr = typeof c.purl === 'string' ? c.purl : undefined;
    const cpeStr = typeof c.cpe === 'string' ? c.cpe : undefined;
    const name = typeof c.name === 'string' ? c.name : '';
    const version = typeof c.version === 'string' ? c.version : '';
    if (!name && !purlStr) throw new InvalidInventory('CycloneDX component is missing its identity');

    const rawScope = typeof c.scope === 'string' ? c.scope.toLowerCase() : 'required';
    const scope: ComponentScope = rawScope === 'optional' || rawScope === 'excluded' ? 'development' : 'runtime';
    const relationship: ComponentRelationship = directRefs.size > 0 ? (directRefs.has(bomRef) ? 'direct' : 'transitive') : 'unknown';
    const hashes = extractObjectHashes(c.hashes, 'alg', 'content');

    if (purlStr) {
      const parsed = parsePurl(purlStr);
      if (!parsed) throw new InvalidInventory('Invalid component PURL');
      collector.add({
        purl: parsed.version ? purlStr : undefined,
        cpe: cpeStr,
        ecosystem: parsed.ecosystem,
        namespace: parsed.namespace,
        name: parsed.name,
        version: parsed.version || version || '0.0.0',
        scope,
        relationship,
        hashes,
      });
    } else {
      collector.add({
        cpe: cpeStr,
        ecosystem: cpeStr?.includes(':microsoft:') ? 'windows' : 'generic',
        namespace: typeof c.group === 'string' ? c.group : undefined,
        name,
        version: version || '0.0.0',
        scope,
        relationship,
        hashes,
      });
    }

    if (Array.isArray(c.components)) {
      for (const nested of c.components) visitComponent(nested);
    }
  };

  if (Array.isArray(doc.components)) {
    for (const c of doc.components) visitComponent(c);
  }

  const vexStatements: EmbeddedVexStatement[] = [];
  if (Array.isArray(doc.vulnerabilities)) {
    for (const vObj of doc.vulnerabilities) {
      if (!vObj || typeof vObj !== 'object') continue;
      const v = vObj as Record<string, unknown>;
      const id = typeof v.id === 'string' ? v.id : '';
      const analysis = (v.analysis ?? {}) as Record<string, unknown>;
      if (id) {
        vexStatements.push({
          id,
          status: typeof analysis.state === 'string' ? analysis.state : 'unknown',
          justification: typeof analysis.justification === 'string' ? analysis.justification : undefined,
        });
      }
    }
  }

  return collector.finish('cyclonedx', {
    toolName,
    documentName: typeof rootComponent.name === 'string' ? rootComponent.name : undefined,
    createdAt: typeof meta.timestamp === 'string' ? meta.timestamp : undefined,
    vexStatements,
  });
}

function parseNugetPackagesLock(doc: Record<string, unknown>): ParsedSbomInput {
  const collector = createCollector();
  for (const tfmValue of Object.values((doc.dependencies ?? {}) as Record<string, unknown>)) {
    if (!tfmValue || typeof tfmValue !== 'object') continue;
    for (const [pkgName, infoObj] of Object.entries(tfmValue as Record<string, unknown>)) {
      if (!infoObj || typeof infoObj !== 'object') continue;
      const info = infoObj as Record<string, unknown>;
      const type = typeof info.type === 'string' ? info.type.toLowerCase() : '';
      if (type === 'project') continue;
      const resolved = typeof info.resolved === 'string' ? info.resolved : '';
      if (resolved) {
        collector.add({
          ecosystem: 'nuget',
          name: pkgName,
          version: resolved,
          scope: 'runtime',
          relationship: type === 'direct' ? 'direct' : 'transitive',
        });
      }
    }
  }
  return collector.finish('nuget-lock', { toolName: 'NuGet packages.lock.json' });
}

function parseDotNetDepsJson(doc: Record<string, unknown>): ParsedSbomInput {
  const collector = createCollector();
  for (const [key, val] of Object.entries((doc.libraries ?? {}) as Record<string, unknown>)) {
    if (!val || typeof val !== 'object' || (val as Record<string, unknown>).type !== 'package') continue;
    const slash = key.indexOf('/');
    if (slash > 0) {
      collector.add({ ecosystem: 'nuget', name: key.slice(0, slash), version: key.slice(slash + 1) });
    }
  }
  return collector.finish('dotnet-deps', { toolName: '.NET deps.json' });
}

function parseDotNetXml(xml: string, format: 'dotnet-csproj' | 'dotnet-props'): ParsedSbomInput {
  const collector = createCollector();
  const warnings: string[] = [];
  const tagRe = /<(PackageReference|PackageVersion)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/gi;
  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(xml)) !== null) {
    const attrs = match[2] ?? '';
    const body = match[3] ?? '';
    const inc = attrs.match(/\bInclude\s*=\s*['"]([^'"]+)['"]/i)?.[1];
    const verAttr = attrs.match(/\bVersion\s*=\s*['"]([^'"]+)['"]/i)?.[1];
    const verBody = body.match(/<Version>([^<]+)<\/Version>/i)?.[1];
    const ver = (verAttr ?? verBody ?? '').trim();
    if (inc && ver && !ver.startsWith('$(')) {
      collector.add({ ecosystem: 'nuget', name: inc, version: ver, scope: 'runtime', relationship: 'direct' });
    } else if (inc && !ver) {
      warnings.push(`NuGet package ${inc} omits inline Version (likely managed via Directory.Packages.props)`);
    }
  }
  return collector.finish(format, {
    toolName: format === 'dotnet-props' ? 'MSBuild Directory.Packages.props' : 'MSBuild .csproj',
    warnings,
  });
}

function parsePackageLockJson(doc: Record<string, unknown>): ParsedSbomInput {
  const collector = createCollector();
  const packages = doc.packages as Record<string, unknown> | undefined;
  if (packages && typeof packages === 'object') {
    for (const [pkgPath, entryObj] of Object.entries(packages)) {
      if (!pkgPath || !entryObj || typeof entryObj !== 'object') continue;
      const entry = entryObj as Record<string, unknown>;
      const version = typeof entry.version === 'string' ? entry.version : '';
      const idx = pkgPath.lastIndexOf('node_modules/');
      if (!version || idx === -1) continue;
      const name = pkgPath.slice(idx + 'node_modules/'.length);
      collector.add({
        ecosystem: 'npm',
        name,
        version,
        scope: entry.dev === true ? 'development' : 'runtime',
        relationship: pkgPath.split('node_modules/').length === 2 ? 'direct' : 'transitive',
      });
    }
  } else if (doc.dependencies && typeof doc.dependencies === 'object') {
    const walkLegacy = (deps: Record<string, unknown>, depth: number) => {
      for (const [name, entryObj] of Object.entries(deps)) {
        if (!entryObj || typeof entryObj !== 'object') continue;
        const entry = entryObj as Record<string, unknown>;
        if (typeof entry.version === 'string') {
          collector.add({
            ecosystem: 'npm',
            name,
            version: entry.version,
            scope: entry.dev === true ? 'development' : 'runtime',
            relationship: depth === 0 ? 'direct' : 'transitive',
          });
        }
        if (entry.dependencies && typeof entry.dependencies === 'object') {
          walkLegacy(entry.dependencies as Record<string, unknown>, depth + 1);
        }
      }
    };
    walkLegacy(doc.dependencies as Record<string, unknown>, 0);
  }
  return collector.finish('npm-lock', {
    toolName: 'npm package-lock.json',
    documentName: typeof doc.name === 'string' ? doc.name : undefined,
  });
}

function parsePnpmLock(text: string): ParsedSbomInput {
  const collector = createCollector();
  const directRuntime = new Set<string>();
  const directDev = new Set<string>();

  let topSection = '';
  let depKind: 'runtime' | 'development' | '' = '';
  let currentImporterPkg = '';
  let currentPkgEntry: { name: string; version: string; hashes?: Record<string, string>; dev?: boolean } | null = null;

  const flushCurrentPkg = () => {
    if (!currentPkgEntry) return;
    const key = `${currentPkgEntry.name.toLowerCase()}@${currentPkgEntry.version}`;
    const isDirectRuntime = directRuntime.has(key);
    const isDirectDev = directDev.has(key);
    collector.add({
      ecosystem: 'npm',
      name: currentPkgEntry.name,
      version: currentPkgEntry.version,
      scope: isDirectRuntime ? 'runtime' : isDirectDev || currentPkgEntry.dev ? 'development' : 'runtime',
      relationship: isDirectRuntime || isDirectDev ? 'direct' : 'transitive',
      hashes: currentPkgEntry.hashes,
    });
    currentPkgEntry = null;
  };

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t')) {
      flushCurrentPkg();
      topSection = rawLine.split(':')[0]?.trim() ?? '';
      depKind = '';
      currentImporterPkg = '';
      continue;
    }

    const indent = rawLine.length - rawLine.trimStart().length;
    if (topSection === 'importers' || topSection === 'dependencies' || topSection === 'devDependencies') {
      if (trimmed === 'dependencies:' || trimmed === 'optionalDependencies:') {
        depKind = 'runtime';
        currentImporterPkg = '';
        continue;
      }
      if (trimmed === 'devDependencies:') {
        depKind = 'development';
        currentImporterPkg = '';
        continue;
      }
      if (topSection === 'dependencies') depKind = 'runtime';
      if (topSection === 'devDependencies') depKind = 'development';

      if (depKind && trimmed.endsWith(':') && !trimmed.startsWith('specifier:') && !trimmed.startsWith('version:')) {
        if ((topSection === 'importers' && indent >= 6) || (topSection !== 'importers' && indent >= 2)) {
          currentImporterPkg = trimmed.slice(0, -1).replace(/^['"]|['"]$/g, '').trim();
        }
        continue;
      }
      if (depKind && currentImporterPkg && trimmed.startsWith('version:')) {
        const verRaw = trimmed.slice('version:'.length).trim().replace(/^['"]|['"]$/g, '');
        const cleanVer = verRaw.split('(')[0]?.split('_')[0]?.trim() ?? '';
        if (cleanVer && !cleanVer.startsWith('link:') && !cleanVer.startsWith('file:')) {
          (depKind === 'runtime' ? directRuntime : directDev).add(`${currentImporterPkg.toLowerCase()}@${cleanVer}`);
        }
      }
      continue;
    }

    if (topSection === 'packages') {
      if (indent === 2 && trimmed.endsWith(':')) {
        flushCurrentPkg();
        let rawKey = trimmed.slice(0, -1).trim().replace(/^['"]|['"]$/g, '');
        if (rawKey.startsWith('/')) rawKey = rawKey.slice(1);
        const parenIdx = rawKey.indexOf('(');
        if (parenIdx > 0) rawKey = rawKey.slice(0, parenIdx);
        const atIdx = rawKey.lastIndexOf('@');
        if (atIdx > 0) {
          const name = rawKey.slice(0, atIdx);
          const verPart = rawKey.slice(atIdx + 1).split('_')[0]?.trim() ?? '';
          if (name && verPart && !verPart.startsWith('link:') && !verPart.startsWith('file:')) {
            currentPkgEntry = { name, version: verPart };
          }
        }
      } else if (currentPkgEntry && indent >= 4) {
        const integrityMatch = trimmed.match(/integrity:\s*([^\s},'"]+)/);
        if (integrityMatch?.[1]) {
          currentPkgEntry.hashes ??= {};
          addSriHash(currentPkgEntry.hashes, integrityMatch[1], 'integrity');
        }
        if (trimmed === 'dev: true') currentPkgEntry.dev = true;
      }
    }
  }
  flushCurrentPkg();
  return collector.finish('pnpm-lock', { toolName: 'pnpm-lock.yaml' });
}

function parseYarnLock(text: string): ParsedSbomInput {
  const collector = createCollector();
  for (const block of text.split(/\r?\n\r?\n+/)) {
    const lines = block.split(/\r?\n/).filter((l) => l.trim() && !l.trimStart().startsWith('#'));
    if (lines.length < 2) continue;
    const header = lines[0]!.trim();
    if (!header.endsWith(':') || header.startsWith('__metadata')) continue;

    const firstSpec = header.slice(0, -1).split(',')[0]?.trim().replace(/^['"]|['"]$/g, '') ?? '';
    if (!firstSpec) continue;

    const protoMatch = firstSpec.match(/@(?:npm|patch|workspace|portal|file|link|exec):/);
    let name = '';
    if (protoMatch?.index && protoMatch.index > 0) {
      name = firstSpec.slice(0, protoMatch.index);
    } else {
      const atIdx = firstSpec.lastIndexOf('@');
      if (atIdx > 0) name = firstSpec.slice(0, atIdx);
    }
    if (!name || firstSpec.includes('@workspace:')) continue;

    let version = '';
    const hashes: Record<string, string> = {};
    for (const line of lines.slice(1)) {
      const t = line.trim();
      const vMatch = t.match(/^version(?::\s*|\s+)["']?([^"'\s]+)["']?/);
      if (vMatch?.[1]) version = vMatch[1];
      const iMatch = t.match(/^(?:integrity|checksum)(?::\s*|\s+)["']?([^"'\s]+)["']?/);
      if (iMatch?.[1]) addSriHash(hashes, iMatch[1], 'checksum');
    }

    if (version && !version.startsWith('0.0.0-use.local')) {
      collector.add({ ecosystem: 'npm', name, version, scope: 'runtime', relationship: 'unknown', hashes });
    }
  }
  return collector.finish('yarn-lock', { toolName: 'yarn.lock' });
}

function parseCargoLock(text: string): ParsedSbomInput {
  const collector = createCollector();
  for (const block of text.split(/\[\[package\]\]/)) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
    if (name && version) collector.add({ ecosystem: 'cargo', name, version });
  }
  return collector.finish('cargo-lock', { toolName: 'Cargo.lock' });
}

function parseRequirementsTxt(text: string): ParsedSbomInput {
  const collector = createCollector();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)/);
    if (match) collector.add({ ecosystem: 'pypi', name: match[1]!, version: match[2]!, relationship: 'direct' });
  }
  return collector.finish('pypi-req', { toolName: 'Python requirements.txt' });
}

function parseGoMod(text: string): ParsedSbomInput {
  const collector = createCollector();
  let inBlock = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/\/\/.*$/, '').trim();
    if (!line) continue;
    if (/^require\s*\(/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ')') {
      inBlock = false;
      continue;
    }
    const clean = line.startsWith('require ') ? line.slice('require '.length).trim() : inBlock ? line : '';
    if (!clean) continue;
    const parts = clean.split(/\s+/);
    if (parts.length >= 2) {
      collector.add({
        ecosystem: 'golang',
        name: parts[0]!,
        version: parts[1]!.replace(/^v/, ''),
        relationship: rawLine.includes('// indirect') ? 'transitive' : 'direct',
      });
    }
  }
  return collector.finish('go-mod', { toolName: 'Go go.mod' });
}

const SECRET_TOOL_RE = /credscan|gitleaks|trufflehog|secret/i;
const IAC_TOOL_RE = /terrascan|checkov|templateanalyzer|arm-ttk|bicep|kics|tfsec/i;

export function parseMsdoSarif(content: string): SarifFindingSummary {
  const doc = JSON.parse(content) as Record<string, unknown>;
  const runs = Array.isArray(doc.runs) ? doc.runs : [];
  const tools: MsdoToolSummary[] = [];
  const allCves = new Set<string>();
  let totalFindings = 0;
  let secretFindingsCount = 0;
  let iacFindingsCount = 0;

  for (const runObj of runs) {
    if (!runObj || typeof runObj !== 'object') continue;
    const run = runObj as Record<string, unknown>;
    const driver = ((run.tool as Record<string, unknown> | undefined)?.driver ?? {}) as Record<string, unknown>;
    const toolName = typeof driver.name === 'string' ? driver.name : 'MSDO Scanner';
    const isSecretTool = SECRET_TOOL_RE.test(toolName);
    const isIacTool = IAC_TOOL_RE.test(toolName);

    const ruleMeta = new Map<string, { secScore: number | null; defaultLevel: string }>();
    if (Array.isArray(driver.rules)) {
      for (const rObj of driver.rules) {
        if (!rObj || typeof rObj !== 'object') continue;
        const r = rObj as Record<string, unknown>;
        const id = typeof r.id === 'string' ? r.id : '';
        if (!id) continue;
        const secRaw = ((r.properties ?? {}) as Record<string, unknown>)['security-severity'];
        const parsedScore = typeof secRaw === 'string' || typeof secRaw === 'number' ? Number.parseFloat(String(secRaw)) : Number.NaN;
        const defaultLevel = (((r.defaultConfiguration as Record<string, unknown> | undefined)?.level as string | undefined) ?? '').toLowerCase();
        ruleMeta.set(id, { secScore: Number.isNaN(parsedScore) ? null : parsedScore, defaultLevel });
      }
    }

    const summary: MsdoToolSummary = {
      toolName,
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      secretFindingsCount: 0,
      iacFindingsCount: 0,
      cveIds: [],
    };
    const toolCves = new Set<string>();

    for (const resObj of Array.isArray(run.results) ? run.results : []) {
      if (!resObj || typeof resObj !== 'object') continue;
      const res = resObj as Record<string, unknown>;
      const ruleId = typeof res.ruleId === 'string' ? res.ruleId : '';
      const meta = ruleMeta.get(ruleId);
      const level = typeof res.level === 'string' ? res.level.toLowerCase() : meta?.defaultLevel || 'warning';
      const msgText =
        typeof (res.message as Record<string, unknown> | undefined)?.text === 'string'
          ? ((res.message as Record<string, unknown>).text as string)
          : '';

      summary.totalFindings += 1;
      totalFindings += 1;

      if (isSecretTool || /secret|credential|token|password/i.test(ruleId)) {
        // Store counts only; never store matched secret snippets
        summary.secretFindingsCount += 1;
        secretFindingsCount += 1;
      } else if (isIacTool || /^(AC_|CKV_|AVD-|AZR-|BCP)/i.test(ruleId)) {
        summary.iacFindingsCount = (summary.iacFindingsCount ?? 0) + 1;
        iacFindingsCount += 1;
      }

      if (meta?.secScore !== null && meta?.secScore !== undefined) {
        const sev = severityFromCvss(meta.secScore);
        if (sev === 'critical') summary.critical += 1;
        else if (sev === 'high') summary.high += 1;
        else if (sev === 'medium') summary.medium += 1;
        else summary.low += 1;
      } else if (level === 'error') {
        summary.high += 1;
      } else if (level === 'warning') {
        summary.medium += 1;
      } else {
        summary.low += 1;
      }

      for (const cve of extractCveIds(ruleId, msgText)) {
        toolCves.add(cve);
        allCves.add(cve);
      }
    }

    summary.cveIds = Array.from(toolCves);
    tools.push(summary);
  }

  return { tools, totalFindings, cveIds: Array.from(allCves), secretFindingsCount, iacFindingsCount };
}
