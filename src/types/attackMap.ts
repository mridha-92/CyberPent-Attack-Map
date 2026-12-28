export type MapDomain = 'enterprise' | 'mobile' | 'ics';

export type MapLens = 'techniques' | 'groups' | 'software';

export type EntityKind = 'tactic' | 'technique' | 'group' | 'software' | 'mitigation' | 'cve';

export type DataSourceState = 'live' | 'cached' | 'stale-cache' | 'embedded-fallback';

export interface AttackTactic {
  id: string;
  name: string;
  shortName: string;
  domain: MapDomain;
  order: number;
  description: string;
  url: string;
  /** Distinct parent techniques (and sub-techniques if counted) derived directly from STIX data. */
  techniqueCount: number;
  parentTechniqueCount: number;
  subTechniqueCount: number;
  /** Alias retained for existing drawers/index compatibility. */
  totalCatalogCount?: number;
}

export interface AttackTechnique {
  id: string;
  name: string;
  parentId?: string;
  subTechniqueCount: number;
  domains: MapDomain[];
  tacticIds: string[];
  description: string;
  platforms: string[];
  dataSources: string[];
  mitigationIds: string[];
  detectionHint?: string;
  url: string;
}

export interface SharedTacticLink {
  id: string;
  domain: MapDomain;
  sourceTacticId: string;
  targetTacticId: string;
  sharedTechniqueIds: string[];
  weight: number;
}

export interface AttackGroup {
  id: string;
  name: string;
  aliases: string[];
  domains: MapDomain[];
  description: string;
  techniqueIds: string[];
  softwareIds: string[];
  origin?: string;
  url: string;
}

export interface AttackSoftware {
  id: string;
  name: string;
  kind: 'malware' | 'tool';
  domains: MapDomain[];
  description: string;
  platforms: string[];
  techniqueIds: string[];
  groupIds: string[];
  url: string;
}

export interface AttackMitigation {
  id: string;
  name: string;
  domains: MapDomain[];
  description: string;
  techniqueIds: string[];
  url: string;
}

export interface LinkedVulnerability {
  id: string;
  title: string;
  description: string;
  cvss?: number;
  epss?: number;
  kev?: boolean;
  ransomware?: boolean;
  vendor?: string;
  product?: string;
  techniqueIds: string[];
  cweIds: string[];
  d3fendControls: string[];
  url: string;
}

export interface AttackMapMeta {
  title: string;
  version: string;
  officialSiteVersion?: string;
  parityVerified?: boolean;
  releaseDate?: string;
  sourceMode: 'embedded' | 'live-sync' | 'stix-upload' | 'flat-json';
  sourceState?: DataSourceState;
  updatedAt: string;
  cacheExpiresAt?: string;
  sourceSummary: string;
  lastError?: string;
}

export interface AttackMapDataset {
  meta: AttackMapMeta;
  tactics: AttackTactic[];
  techniques: AttackTechnique[];
  sharedTacticLinks: SharedTacticLink[];
  groups: AttackGroup[];
  software: AttackSoftware[];
  mitigations: AttackMitigation[];
  vulnerabilities: LinkedVulnerability[];
}

export interface SelectedEntityRef {
  kind: EntityKind;
  id: string;
}

export type FooterIndexTab = 'tactics' | 'techniques' | 'groups' | 'software' | 'mitigations';
