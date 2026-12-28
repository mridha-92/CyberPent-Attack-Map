import type {
  EntityStatus,
  EntityType,
  EvidenceMethod,
  KnowledgeGraphMeta,
  MetricHistoryRecord,
  RawSnapshotMeta,
  RelationshipTypeRule,
  ReviewStatus,
} from './knowledgeGraph.ts';

export type NamedPathId = 'cve-to-mitigation' | 'group-to-mitigation' | 'malware-to-detection';

export interface CompactAliasEntry {
  alias: string;
  normalized: string;
  source: string;
}

/** Lightweight row powering grouped search, Table View, and CSV export. */
export interface KgSearchEntityRow {
  id: string;
  type: EntityType;
  namespace: string;
  external_id: string;
  name: string;
  status: EntityStatus;
  aliases: CompactAliasEntry[];
  domains: string[];
  kev: boolean;
  ransomware_use: boolean;
  epss_score: number | null;
  cvss_v3: number | null;
  rel_count: number;
  methods: EvidenceMethod[];
  shard: string;
}

export interface KgSearchIndexShard {
  schema_version: string;
  generated_at: string;
  entities: KgSearchEntityRow[];
}

/**
 * Compact directed edge table using integer indices into entity_ids and rel_types:
 * [edge_id, source_idx, target_idx, rel_type_idx, method_code, review_code]
 * method_code: 0=official, 1=analyst, 2=inferred
 * review_code: 0=approved, 1=pending, 2=rejected
 */
export type KgCompactEdgeTuple = [string, number, number, number, 0 | 1 | 2, 0 | 1 | 2];

export interface KgCompactEdgesShard {
  schema_version: string;
  generated_at: string;
  entity_ids: string[];
  rel_types: string[];
  edges: KgCompactEdgeTuple[];
}

/** In-memory decoded edge used by KnowledgeGraphQueryEngine. */
export interface KgCompactEdge {
  id: string;
  s: string;
  t: string;
  y: string;
  m: EvidenceMethod;
  r: ReviewStatus;
}

/**
 * Dictionary-deduped evidence tuple:
 * [id, rel_id, method_code, source_i, url_i, excerpt, version_i, published_at, retrieved_i]
 */
export type KgPackedEvidenceTuple = [string, string, 0 | 1 | 2, number, number, string, number, string | null, number];

export interface KgExpandedEvidence {
  id: string;
  relationship_id: string;
  method: EvidenceMethod;
  source: string;
  url: string;
  excerpt: string;
  source_version: string;
  published_at: string | null;
  retrieved_at: string;
}

export interface KgEntityDetailPayload {
  id: string;
  type: EntityType;
  namespace: string;
  external_id: string;
  name: string;
  status: EntityStatus;
  attributes: Record<string, unknown>;
  aliases: CompactAliasEntry[];
  metrics: MetricHistoryRecord[];
  evidence: KgPackedEvidenceTuple[];
}

export interface KgDetailShard {
  shard: string;
  entity_type: EntityType;
  sources: string[];
  urls: string[];
  versions: string[];
  retrieved: string[];
  entities: Record<string, KgEntityDetailPayload>;
}

export interface KgManifest {
  meta: KnowledgeGraphMeta;
  relationship_types: RelationshipTypeRule[];
  raw_snapshots: RawSnapshotMeta[];
  counts: {
    entities: number;
    aliases: number;
    relationships: number;
    evidence: number;
    metric_history: number;
    by_type: Partial<Record<EntityType, number>>;
    by_relationship_type: Record<string, number>;
    by_method: Record<EvidenceMethod, number>;
  };
  files: {
    search_index: string;
    compact_edges: string;
    detail_shards: Record<string, { path: string; entity_count: number; bytes: number }>;
  };
  sizes: {
    raw_combined_bytes: number;
    sharded_total_bytes: number;
    search_index_bytes: number;
    compact_edges_bytes: number;
  };
  entity_shard_map_note: string;
}

export interface KgSearchOptions {
  q?: string;
  types?: EntityType[];
  methods?: EvidenceMethod[];
  reviewStatus?: ReviewStatus[];
  status?: EntityStatus[];
  kevOnly?: boolean;
  page?: number;
  limit?: number;
}

export interface KgSearchMatch {
  entity: KgSearchEntityRow;
  match_field: 'external_id' | 'name' | 'alias';
  matched_aliases: CompactAliasEntry[];
  score: number;
}

export interface KgSearchResult {
  query: string;
  page: number;
  limit: number;
  total: number;
  total_pages: number;
  capped: boolean;
  items: KgSearchMatch[];
  grouped: Partial<Record<EntityType, KgSearchMatch[]>>;
  collision_aliases: Array<{ normalized_alias: string; count: number; entity_ids: string[] }>;
}

export interface KgConnectionItem {
  relationship_id: string;
  relationship_type: string;
  direction: 'outgoing' | 'incoming';
  review_status: ReviewStatus;
  reliability: EvidenceMethod;
  peer: KgSearchEntityRow;
  evidence: KgExpandedEvidence[];
}

export interface KgEntityDetailResult {
  entity: KgSearchEntityRow;
  attributes: Record<string, unknown>;
  aliases: CompactAliasEntry[];
  metrics: MetricHistoryRecord[];
  replacements: KgSearchEntityRow[];
  connections_total: number;
  connections_by_type: Partial<Record<EntityType, KgConnectionItem[]>>;
  page: number;
  limit: number;
  total_pages: number;
}

export interface KgPathHop {
  relationship_id: string;
  relationship_type: string;
  direction: 'outgoing' | 'incoming';
  from_id: string;
  to_id: string;
  reliability: EvidenceMethod;
}

export interface KgPathNodeRef {
  id: string;
  type: EntityType;
  external_id: string;
  name: string;
  status: EntityStatus;
}

export interface KgPathResultItem {
  route_kind: 'direct' | 'indirect';
  reliability: EvidenceMethod;
  nodes: KgPathNodeRef[];
  hops: KgPathHop[];
}

export interface KgNamedPathResponse {
  path_id: NamedPathId;
  label: string;
  start_entity: KgPathNodeRef;
  disclaimer: string | null;
  max_per_step: number;
  page: number;
  limit: number;
  total: number;
  total_pages: number;
  truncated: boolean;
  paths: KgPathResultItem[];
}

export interface KgRelatedTechnique {
  entity_id: string;
  external_id: string;
  name: string;
  hops: number;
  reliability: EvidenceMethod;
  via_relationship: string;
}
