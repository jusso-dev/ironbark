import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseMsdoSarif, parseSbomOrLockfile } from '../src/sbom/parsers.js';
import { buildPurl, parsePurl, parseStackToken } from '../src/sbom/purl.js';
import { compareVersions, isVersionInRange } from '../src/sbom/version.js';

describe('PURL & Version Matchers', () => {
  it('parses scoped npm, NuGet, Maven, and CPE tokens safely', () => {
    const npmScoped = parsePurl('pkg:npm/@azure/identity@4.1.0');
    expect(npmScoped?.ecosystem).toBe('npm');
    expect(npmScoped?.name).toBe('@azure/identity');
    expect(npmScoped?.version).toBe('4.1.0');

    const nuget = parsePurl('pkg:nuget/Newtonsoft.Json@12.0.3');
    expect(nuget?.ecosystem).toBe('nuget');
    expect(nuget?.canonicalName).toBe('newtonsoft.json');

    // Maven group:artifact round-trips without double-prefixing namespace
    const maven = parsePurl('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1');
    expect(maven?.namespace).toBe('org.apache.logging.log4j');
    expect(maven?.name).toBe('org.apache.logging.log4j:log4j-core');
    expect(maven?.purl).toBe('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1');
    expect(buildPurl({ ecosystem: 'maven', namespace: maven!.namespace, name: maven!.name, version: maven!.version })).toBe(
      'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    );

    // Malformed percent-encoding in PURL returns null instead of throwing URIError
    expect(parsePurl('pkg:npm/%ZZ@1.0.0')).toBeNull();

    // CPE tokens preserve colons without being mangled as Maven group:artifact
    const token = parseStackToken('cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*');
    expect(token?.ecosystem).toBe('windows');
    expect(token?.version).toBe('4.8');
  });

  it('compares 4-part Windows/NuGet, PEP 440 dev/post, and non-numeric version ranges accurately', () => {
    expect(compareVersions('10.0.20348.2582', '10.0.20348.2655')).toBe(-1);
    expect(compareVersions('8.0.5', '8.0.4')).toBe(1);
    expect(compareVersions('1.0.0.dev1', '1.0.0a1')).toBe(-1);
    expect(compareVersions('1.0.0a1', '1.0.0')).toBe(-1);
    expect(compareVersions('1.0.0', '1.0.0.post0')).toBe(-1);
    expect(compareVersions('1.0.0.post0', '1.0.0.post1')).toBe(-1);

    expect(isVersionInRange('8.0.4', '>= 8.0.0, < 8.0.5')).toBe(true);
    expect(isVersionInRange('8.0.5', '>= 8.0.0, < 8.0.5')).toBe(false);
    expect(isVersionInRange('6.0.9', '[6.0.0, 6.0.10)')).toBe(true);
    expect(isVersionInRange('6.0.10', '[6.0.0, 6.0.10)')).toBe(false);

    // Non-numeric strings must not match numeric bounds as 0.0.0, but exact match still works
    expect(isVersionInRange('not-a-version', '< 1.0.0')).toBe(false);
    expect(isVersionInRange('deadbeef', '= deadbeef')).toBe(true);
  });
});

describe('SBOM, Lockfile, and MSDO SARIF Parsers', () => {
  it('parses Microsoft sbom-tool SPDX 2.2 manifest', () => {
    const raw = fs.readFileSync(path.resolve('examples/sboms/contoso-dotnet8-ms-sbom.spdx.json'), 'utf8');
    const parsed = parseSbomOrLockfile(raw, 'manifest.spdx.json');
    expect(parsed.format).toBe('spdx-2.2-ms');
    expect(parsed.toolName).toContain('Microsoft.SBOMTool');
    expect(parsed.components.length).toBe(5);
    expect(parsed.components.find((c) => c.name === 'System.Text.Json')?.relationship).toBe('direct');
  });

  it('unwraps GitHub Dependency Graph { sbom } SPDX 2.3 envelope', () => {
    const ghSbom = JSON.stringify({
      sbom: {
        spdxVersion: 'SPDX-2.3',
        SPDXID: 'SPDXRef-DOCUMENT',
        name: 'com.github.contoso/portal',
        documentDescribes: ['SPDXRef-Root'],
        packages: [
          { SPDXID: 'SPDXRef-Root', name: 'com.github.contoso/portal', versionInfo: 'main' },
          {
            SPDXID: 'SPDXRef-Lodash',
            name: 'npm:lodash',
            versionInfo: '4.17.20',
            externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.20' }],
          },
        ],
        relationships: [
          { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Lodash' },
        ],
      },
    });
    const parsed = parseSbomOrLockfile(ghSbom, 'gh-sbom.json');
    expect(parsed.format).toBe('spdx-github');
    expect(parsed.components).toHaveLength(1);
    expect(parsed.components[0]?.purl).toBe('pkg:npm/lodash@4.17.20');
  });

  it('parses CycloneDX 1.5, NuGet lockfile, .csproj (without cross-tag spanning), Directory.Packages.props, and *.deps.json', () => {
    const cdx = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { type: 'library', name: 'Azure.Identity', version: '1.11.2', purl: 'pkg:nuget/Azure.Identity@1.11.2' },
      ],
      vulnerabilities: [{ id: 'CVE-2024-35255', analysis: { state: 'in_triage' } }],
    });
    const parsedCdx = parseSbomOrLockfile(cdx, 'bom.cdx.json');
    expect(parsedCdx.format).toBe('cyclonedx');
    expect(parsedCdx.components[0]?.name).toBe('Azure.Identity');

    const nugetLock = JSON.stringify({
      version: 1,
      dependencies: {
        'net8.0': {
          'System.Text.Json': { type: 'Direct', resolved: '8.0.4' },
          'MyApp.Core': { type: 'Project', resolved: '1.0.0' },
        },
      },
    });
    const parsedLock = parseSbomOrLockfile(nugetLock, 'packages.lock.json');
    expect(parsedLock.format).toBe('nuget-lock');
    expect(parsedLock.components).toHaveLength(1);

    // Versionless PackageReference followed by a versioned one must not steal Version across tags
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="CentralManaged" /><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>`;
    const parsedProj = parseSbomOrLockfile(csproj, 'App.csproj');
    expect(parsedProj.format).toBe('dotnet-csproj');
    expect(parsedProj.components).toHaveLength(1);
    expect(parsedProj.components[0]?.canonicalName).toBe('newtonsoft.json');

    const props = `<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" /></ItemGroup></Project>`;
    const parsedProps = parseSbomOrLockfile(props, 'Directory.Packages.props');
    expect(parsedProps.format).toBe('dotnet-props');
    expect(parsedProps.components[0]?.name).toBe('Serilog');

    const depsJson = JSON.stringify({
      runtimeTarget: { name: '.NETCoreApp,Version=v8.0' },
      libraries: { 'Azure.Identity/1.11.2': { type: 'package' }, 'MyApp/1.0.0': { type: 'project' } },
    });
    const parsedDeps = parseSbomOrLockfile(depsJson, 'App.deps.json');
    expect(parsedDeps.format).toBe('dotnet-deps');
    expect(parsedDeps.components).toHaveLength(1);
    expect(parsedDeps.components[0]?.name).toBe('Azure.Identity');
  });

  it('parses polyglot lockfiles: package-lock.json, Cargo.lock, go.mod, and requirements.txt', () => {
    const npmLock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { hono: '^4.0.0' } },
        'node_modules/hono': { version: '4.10.6', integrity: 'sha512-abc==' },
        'node_modules/vitest': { version: '4.1.11', dev: true },
      },
    });
    const pNpm = parseSbomOrLockfile(npmLock, 'package-lock.json');
    expect(pNpm.format).toBe('npm-lock');
    expect(pNpm.components.find((c) => c.name === 'hono')).toMatchObject({ relationship: 'direct', scope: 'runtime' });
    expect(pNpm.components.find((c) => c.name === 'vitest')?.scope).toBe('development');

    const cargoLock = `[[package]]\nname = "serde"\nversion = "1.0.210"\n`;
    const pCargo = parseSbomOrLockfile(cargoLock, 'Cargo.lock');
    expect(pCargo.format).toBe('cargo-lock');
    expect(pCargo.components[0]?.purl).toBe('pkg:cargo/serde@1.0.210');

    const goMod = `module example.com/app\nrequire(\n  golang.org/x/net v0.25.0\n  golang.org/x/sys v0.20.0 // indirect\n)\n`;
    const pGo = parseSbomOrLockfile(goMod, 'go.mod');
    expect(pGo.format).toBe('go-mod');
    expect(pGo.components.find((c) => c.name === 'golang.org/x/net')).toMatchObject({ version: '0.25.0', relationship: 'direct' });
    expect(pGo.components.find((c) => c.name === 'golang.org/x/sys')?.relationship).toBe('transitive');

    const pyReq = `requests[security]==2.31.0 # pinned\n-r other.txt\n`;
    const pPy = parseSbomOrLockfile(pyReq, 'requirements.txt');
    expect(pPy.format).toBe('pypi-req');
    expect(pPy.components[0]?.purl).toBe('pkg:pypi/requests@2.31.0');
  });

  it('parses MSDO SARIF using rule defaultConfiguration.level and without retaining secret snippets', () => {
    const sarif = JSON.stringify({
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'Trivy',
              rules: [
                { id: 'CVE-2024-43485', properties: { 'security-severity': '7.5' } },
                { id: 'RULE-DEFAULT-ERR', defaultConfiguration: { level: 'error' } },
              ],
            },
          },
          results: [
            { ruleId: 'CVE-2024-43485', level: 'error', message: { text: 'Vulnerable System.Text.Json' } },
            { ruleId: 'RULE-DEFAULT-ERR', message: { text: 'Missing explicit result level' } },
          ],
        },
        {
          tool: { driver: { name: 'CredScan', rules: [{ id: 'CSCAN001' }] } },
          results: [{ ruleId: 'CSCAN001', level: 'error', message: { text: 'SECRET_TOKEN_SHOULD_NOT_BE_KEPT' } }],
        },
      ],
    });
    const summary = parseMsdoSarif(sarif);
    expect(summary.totalFindings).toBe(3);
    expect(summary.tools[0]?.high).toBe(2);
    expect(summary.secretFindingsCount).toBe(1);
    expect(summary.cveIds).toEqual(['CVE-2024-43485']);
    expect(JSON.stringify(summary)).not.toContain('SECRET_TOKEN_SHOULD_NOT_BE_KEPT');
  });
});
