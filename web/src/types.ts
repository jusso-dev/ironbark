import type {
  CorrelatedCve,
  RepositoryRecord,
  RuntimeAsset,
  Severity,
  StackEvaluationResult,
} from '../../src/shared/types';

export {
  DATABASE_LABELS,
  type ConnectorStatus,
  type CorrelatedCve,
  type EscalationEvent,
  type EvidenceSource,
  type IndexPayload,
  type LiveIncident,
  type RepositoryRecord,
  type RuntimeAsset,
  type Severity,
  type StackEvaluationResult,
  type StackPackageResult,
} from '../../src/shared/types';

export type StackEvaluateResponse = StackEvaluationResult & {
  format?: string;
  warnings?: string[];
};

export interface CveDetailResponse {
  cve: CorrelatedCve;
  blastRadius: {
    repositories: Array<{
      id: string;
      fullName: string;
      platform: string;
      packageName: string;
      version: string;
      fixedVersions: string[];
    }>;
    assets: Array<{
      id: string;
      name: string;
      exposure: string;
      platform: string;
      packageName: string;
      version: string;
    }>;
  };
}

export interface RepoDetailResponse {
  repository: RepositoryRecord;
  assets: RuntimeAsset[];
  evaluation: StackEvaluationResult;
}

export interface AssetDetailResponse {
  asset: RuntimeAsset;
  linkedRepo: RepositoryRecord | null;
  evaluation: StackEvaluationResult;
}

export interface PackageSummary {
  ecosystem: string;
  name: string;
  versions: string[];
  repositoryCount: number;
  assetCount: number;
  advisoryCount: number;
  worstSeverity: Severity;
}

export interface PackageDetailResponse {
  ecosystem: string;
  name: string;
  advisories: Array<{
    advisoryId: string;
    cveId: string | null;
    title: string;
    severity: string;
    ranges: string[];
    fixedVersions: string[];
  }>;
  occurrences: Array<{
    version: string;
    scope: string;
    repoName: string | null;
    assetName: string | null;
    affected: boolean;
    status: 'affected' | 'clean' | 'undetermined';
  }>;
}

export interface SearchHit {
  entityType: string;
  entityId: string;
  title: string;
  subtitle: string;
}
