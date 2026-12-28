export type NodeGroup =
  | 'cve'
  | 'cwe'
  | 'capec'
  | 'technique'
  | 'subtechnique'
  | 'tactic'
  | 'mitigation'
  | 'd3fend'
  | 'group'
  | 'software';

export type AttackDomain = 'enterprise' | 'mobile' | 'ics' | 'cross';

export type SeverityBand = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export type EdgeRelationship =
  | 'exploits_weakness'
  | 'enables_pattern'
  | 'maps_to_technique'
  | 'belongs_to_tactic'
  | 'mitigated_by'
  | 'defended_by'
  | 'subtechnique_of'
  | 'used_by'
  | 'uses_software';

export interface GraphNode {
  id: string;
  label: string;
  group: NodeGroup;
  domain: AttackDomain;
  externalId: string;
  description: string;
  severity?: SeverityBand;
  cvss?: number;
  kev?: boolean;
  ransomware?: boolean;
  tactics?: string[];
  platforms?: string[];
  vendor?: string;
  product?: string;
  dateAdded?: string;
  epss?: number;
  epssPercentile?: number;
  bypassContext?: string;
  source: string;
  url: string;
  parent?: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship: EdgeRelationship;
  label: string;
  weight?: number;
}

export interface SourceStatus {
  id: string;
  name: string;
  url: string;
  status: 'synced' | 'cached' | 'partial' | 'error' | 'skipped';
  itemCount: number;
  message?: string;
  fetchedAt?: string;
}

export interface GraphMetadata {
  title: string;
  generatedAt: string;
  pipelineMode: 'bundled' | 'live-sync' | 'github-actions' | 'custom-upload';
  domains: AttackDomain[];
  attackVersion: string;
  nodeCount: number;
  edgeCount: number;
  sources: SourceStatus[];
}

export interface AttackGraphData {
  metadata: GraphMetadata;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export type ThemeMode = 'obsidian' | 'light' | 'blueprint';

export type GraphEngine = 'constellation' | 'class-map' | 'cytoscape' | 'd3';

export type ClassMapGroupBy = 'cwe' | 'tactic' | 'domain';

export type ClassMapSortBy = 'epss' | 'cvss' | 'date';

export type CytoscapeLayoutMode = 'clustered' | 'hierarchy' | 'concentric' | 'grid';

export type ViewMode = 'overview' | 'graph' | 'playbooks' | 'analytics' | 'table' | 'pipeline';

export interface FilterState {
  search: string;
  domains: Record<AttackDomain, boolean>;
  groups: Record<NodeGroup, boolean>;
  minCvss: number;
  minEpss: number;
  kevOnly: boolean;
  ransomwareOnly: boolean;
  tacticFilter: string | null;
  mitigationFocus: string | null;
}

export interface SyncRequestOptions {
  domains: ('enterprise' | 'mobile' | 'ics')[];
  maxCves: number;
  includeCwe: boolean;
  includeCapec: boolean;
  includeD3fend: boolean;
  includeNvd: boolean;
  includeEpss?: boolean;
}
