/**
 * Option 2 (GitHub-only static JSON graph) relational schema types.
 * Mirrors the PostgreSQL DDL in data/schema/schema.sql 1:1 so the static graph
 * keeps strict identity, foreign-key, evidence, and lifecycle invariants and can
 * later move into PostgreSQL without redesigning relationship tables.
 */

export const ENTITY_TYPES = [
  // ATT&CK
  'tactic',
  'technique',
  'sub_technique',
  'mitigation',
  'detection_strategy',
  'group',
  'campaign',
  'malware',
  'tool',
  // Vulnerabilities
  'cve',
  'cwe',
  'capec',
  'vendor',
  'product',
  // Knowledge
  'advisory',
  'report',
  'case_study',
  // Indicators (schema-supported; do not ingest yet)
  'indicator',
] as const;

export type EntityType = (typeof ENTITY_TYPES)[number];

export const ENTITY_STATUSES = ['active', 'deprecated', 'revoked'] as const;
export type EntityStatus = (typeof ENTITY_STATUSES)[number];

export const REVIEW_STATUSES = ['approved', 'pending', 'rejected'] as const;
export type ReviewStatus = (typeof REVIEW_STATUSES)[number];

export const EVIDENCE_METHODS = ['official', 'analyst', 'inferred'] as const;
export type EvidenceMethod = (typeof EVIDENCE_METHODS)[number];

export const MERGE_CANDIDATE_STATUSES = ['pending', 'merged', 'dismissed'] as const;
export type MergeCandidateStatus = (typeof MERGE_CANDIDATE_STATUSES)[number];

/** entities(id, type, namespace, external_id, name, attributes, status), unique on (namespace, external_id) */
export interface GraphEntity {
  id: string;
  type: EntityType;
  namespace: string;
  external_id: string;
  name: string;
  attributes: Record<string, unknown>;
  status: EntityStatus;
  /** Restricted records are stripped before publishing public GitHub Pages JSON. */
  is_restricted?: boolean;
  /** Never exposed in public snapshots or public API responses. */
  private_notes?: string;
  created_at: string;
  updated_at: string;
}

/** aliases(entity_id, alias, source) — multiple entities may share the same alias */
export interface GraphAlias {
  id: string;
  entity_id: string;
  alias: string;
  normalized_alias: string;
  source: string;
  is_restricted?: boolean;
  created_at: string;
}

/** relationship_types: defines allowed source and target entity types */
export interface RelationshipTypeRule {
  type: string;
  label: string;
  description: string;
  allowed_source_types: EntityType[];
  allowed_target_types: EntityType[];
  directed: boolean;
  /** Whether a single shared technique can ever justify this edge (false for group->cve). */
  allow_shared_technique_inference: boolean;
}

/** relationships(source_id, target_id, type, review_status), unique on (source_id, target_id, type) */
export interface GraphRelationship {
  id: string;
  source_id: string;
  target_id: string;
  type: string;
  review_status: ReviewStatus;
  is_restricted?: boolean;
  private_notes?: string;
  created_at: string;
  updated_at: string;
}

/** evidence(relationship_id, method, source, url, excerpt, source_version, published_at, retrieved_at) */
export interface GraphEvidence {
  id: string;
  relationship_id: string;
  method: EvidenceMethod;
  source: string;
  url: string;
  excerpt: string;
  source_version: string;
  published_at: string | null;
  retrieved_at: string;
  is_restricted?: boolean;
}

/** metric_history(entity_id, metric, value, version, source, recorded_at) */
export interface MetricHistoryRecord {
  id: string;
  entity_id: string;
  metric: string;
  value: number | string | boolean;
  version: string;
  source: string;
  recorded_at: string;
}

/** Queued potential duplicates — never auto-merge on name similarity alone */
export interface MergeCandidateRecord {
  id: string;
  entity_a_id: string;
  entity_b_id: string;
  reason: string;
  similarity_score: number;
  status: MergeCandidateStatus;
  reviewed_by?: string;
  reviewed_at?: string;
  created_at: string;
}

/** Raw upstream snapshot metadata & reuse terms for provenance */
export interface RawSnapshotMeta {
  source_id: string;
  source_name: string;
  url: string;
  format: string;
  license: string;
  version: string;
  sha256: string;
  byte_length: number;
  retrieved_at: string;
  status: 'ok' | 'stale' | 'failed';
}

/** Change audit log (used in Git PR / curation workflow history) */
export interface ChangeLogEntry {
  id: string;
  actor: string;
  action: 'create' | 'update' | 'approve' | 'reject' | 'merge' | 'revert';
  target_table: 'entities' | 'aliases' | 'relationships' | 'evidence' | 'merge_candidates';
  target_id: string;
  before_state: Record<string, unknown> | null;
  after_state: Record<string, unknown> | null;
  reverted_at?: string;
  created_at: string;
}

export interface KnowledgeGraphMeta {
  schema_version: string;
  mode: 'github-static-json';
  generated_at: string;
  data_versions: Record<string, string>;
  note: string;
}

/** Full curation store (validated internally; never publish restricted/private fields) */
export interface KnowledgeGraphStore {
  meta: KnowledgeGraphMeta;
  relationship_types: RelationshipTypeRule[];
  entities: GraphEntity[];
  aliases: GraphAlias[];
  relationships: GraphRelationship[];
  evidence: GraphEvidence[];
  metric_history: MetricHistoryRecord[];
  merge_candidates: MergeCandidateRecord[];
  raw_snapshots: RawSnapshotMeta[];
  change_log: ChangeLogEntry[];
}

/** Sanitized public artifact safe for GitHub Pages and public read endpoints */
export interface PublicKnowledgeGraphSnapshot {
  meta: KnowledgeGraphMeta;
  relationship_types: RelationshipTypeRule[];
  entities: Array<Omit<GraphEntity, 'private_notes' | 'is_restricted'>>;
  aliases: Array<Omit<GraphAlias, 'is_restricted'>>;
  relationships: Array<Omit<GraphRelationship, 'private_notes' | 'is_restricted'>>;
  evidence: Array<Omit<GraphEvidence, 'is_restricted'>>;
  metric_history: MetricHistoryRecord[];
  raw_snapshots: RawSnapshotMeta[];
}

export interface ValidationIssue {
  code: string;
  severity: 'error' | 'warning';
  table: string;
  record_id?: string;
  message: string;
}

export interface ValidationReport {
  valid: boolean;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  counts: {
    entities: number;
    aliases: number;
    relationship_types: number;
    relationships: number;
    evidence: number;
    metric_history: number;
    merge_candidates: number;
  };
}
