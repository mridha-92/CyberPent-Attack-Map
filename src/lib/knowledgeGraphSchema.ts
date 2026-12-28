import {
  ENTITY_STATUSES,
  ENTITY_TYPES,
  EVIDENCE_METHODS,
  MERGE_CANDIDATE_STATUSES,
  REVIEW_STATUSES,
  type EntityStatus,
  type EntityType,
  type EvidenceMethod,
  type KnowledgeGraphStore,
  type MergeCandidateStatus,
  type PublicKnowledgeGraphSnapshot,
  type RelationshipTypeRule,
  type ReviewStatus,
  type ValidationIssue,
  type ValidationReport,
} from '../types/knowledgeGraph.ts';

export const KNOWLEDGE_GRAPH_SCHEMA_VERSION = '1.0.0';

const ENTITY_TYPE_SET = new Set<string>(ENTITY_TYPES);
const ENTITY_STATUS_SET = new Set<string>(ENTITY_STATUSES);
const REVIEW_STATUS_SET = new Set<string>(REVIEW_STATUSES);
const EVIDENCE_METHOD_SET = new Set<string>(EVIDENCE_METHODS);
const MERGE_STATUS_SET = new Set<string>(MERGE_CANDIDATE_STATUSES);

/**
 * Default relationship_types registry. Adding new entity types (including Indicators)
 * only requires updating allowed_source_types/allowed_target_types here — never
 * redesigning the relationships table.
 */
export const DEFAULT_RELATIONSHIP_TYPES: RelationshipTypeRule[] = [
  {
    type: 'in_tactic',
    label: 'In Tactic',
    description: 'Technique or sub-technique belongs to a tactic phase.',
    allowed_source_types: ['technique', 'sub_technique'],
    allowed_target_types: ['tactic'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'subtechnique_of',
    label: 'Sub-technique Of',
    description: 'Sub-technique specializes a parent ATT&CK technique.',
    allowed_source_types: ['sub_technique'],
    allowed_target_types: ['technique'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'uses',
    label: 'Uses',
    description: 'Threat group, campaign, malware, or tool uses a technique, sub-technique, or software.',
    allowed_source_types: ['group', 'campaign', 'malware', 'tool'],
    allowed_target_types: ['technique', 'sub_technique', 'malware', 'tool'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'mitigates',
    label: 'Mitigates',
    description: 'Defensive mitigation reduces risk of a technique or sub-technique.',
    allowed_source_types: ['mitigation'],
    allowed_target_types: ['technique', 'sub_technique'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'detects',
    label: 'Detects',
    description: 'Detection strategy observes behaviors linked to a technique or sub-technique.',
    allowed_source_types: ['detection_strategy'],
    allowed_target_types: ['technique', 'sub_technique'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'attributed_to',
    label: 'Attributed To',
    description: 'Campaign is attributed to a threat group by cited reporting.',
    allowed_source_types: ['campaign'],
    allowed_target_types: ['group'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'replaced_by',
    label: 'Replaced By',
    description: 'Revoked or deprecated entity points to its active replacement.',
    allowed_source_types: [...ENTITY_TYPES],
    allowed_target_types: [...ENTITY_TYPES],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'exploits',
    label: 'Exploits / Enables',
    description:
      'Direct cited link between a CVE and an adversary technique, or direct reporting of an actor/campaign/malware exploiting a CVE. Never inferred from shared techniques alone.',
    allowed_source_types: ['cve', 'group', 'campaign', 'malware', 'tool'],
    allowed_target_types: ['cve', 'technique', 'sub_technique'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'has_weakness',
    label: 'Has Weakness',
    description: 'Vulnerability maps to an underlying CWE weakness.',
    allowed_source_types: ['cve'],
    allowed_target_types: ['cwe'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'maps_to_pattern',
    label: 'Maps To Pattern',
    description: 'CWE maps to a CAPEC attack pattern, or CAPEC maps to an ATT&CK technique.',
    allowed_source_types: ['cwe', 'capec'],
    allowed_target_types: ['capec', 'technique', 'sub_technique'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'affects_vendor',
    label: 'Affects Vendor',
    description: 'Vulnerability impacts software/hardware from a vendor.',
    allowed_source_types: ['cve'],
    allowed_target_types: ['vendor'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'affects_product',
    label: 'Affects Product',
    description: 'Vulnerability impacts a specific product.',
    allowed_source_types: ['cve'],
    allowed_target_types: ['product'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'belongs_to_vendor',
    label: 'Belongs To Vendor',
    description: 'Product is produced or maintained by a vendor.',
    allowed_source_types: ['product'],
    allowed_target_types: ['vendor'],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'documents',
    label: 'Documents',
    description: 'Advisory, report, or case study cites any entity (including future indicators).',
    allowed_source_types: ['advisory', 'report', 'case_study'],
    allowed_target_types: [...ENTITY_TYPES],
    directed: true,
    allow_shared_technique_inference: false,
  },
  {
    type: 'indicates',
    label: 'Indicates',
    description: 'Schema-ready edge type for future indicator ingestion.',
    allowed_source_types: ['indicator'],
    allowed_target_types: ['group', 'campaign', 'malware', 'tool', 'technique', 'sub_technique', 'cve'],
    directed: true,
    allow_shared_technique_inference: false,
  },
];

export function normalizeAlias(raw: string): string {
  return raw.trim().replace(/\s+/g, ' ').toLowerCase();
}

export function makeEntityKey(namespace: string, externalId: string): string {
  return `${namespace.trim().toLowerCase()}::${externalId.trim().toUpperCase()}`;
}

export function makeRelationshipKey(sourceId: string, targetId: string, type: string): string {
  return `${sourceId}|${targetId}|${type}`;
}

export function isValidEntityType(value: string): value is EntityType {
  return ENTITY_TYPE_SET.has(value);
}

export function isValidEntityStatus(value: string): value is EntityStatus {
  return ENTITY_STATUS_SET.has(value);
}

export function isValidReviewStatus(value: string): value is ReviewStatus {
  return REVIEW_STATUS_SET.has(value);
}

export function isValidEvidenceMethod(value: string): value is EvidenceMethod {
  return EVIDENCE_METHOD_SET.has(value);
}

export function isValidMergeCandidateStatus(value: string): value is MergeCandidateStatus {
  return MERGE_STATUS_SET.has(value);
}

/** Rejects javascript:, data:, file:, or malformed URLs in evidence records. */
export function sanitizeEvidenceUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Validates all relational, uniqueness, foreign-key, type-matrix, URL safety,
 * and lifecycle invariants of a KnowledgeGraphStore.
 */
export function validateKnowledgeGraph(store: KnowledgeGraphStore): ValidationReport {
  const errors: ValidationIssue[] = [];
  const warnings: ValidationIssue[] = [];

  const pushErr = (code: string, table: string, message: string, record_id?: string) =>
    errors.push({ code, severity: 'error', table, record_id, message });
  const pushWarn = (code: string, table: string, message: string, record_id?: string) =>
    warnings.push({ code, severity: 'warning', table, record_id, message });

  // 1. Validate relationship_types registry
  const relRuleMap = new Map<string, RelationshipTypeRule>();
  for (const rule of store.relationship_types ?? []) {
    if (!rule.type) {
      pushErr('REL_TYPE_EMPTY', 'relationship_types', 'Relationship type name is required.');
      continue;
    }
    if (relRuleMap.has(rule.type)) {
      pushErr('REL_TYPE_DUPLICATE', 'relationship_types', `Duplicate relationship type: ${rule.type}`, rule.type);
      continue;
    }
    relRuleMap.set(rule.type, rule);
  }

  // 2. Validate entities (PK uniqueness, (namespace, external_id) uniqueness, type/status enums)
  const entityById = new Map<string, { type: EntityType; status: EntityStatus }>();
  const entityKeySet = new Set<string>();
  const revokedEntityIds: string[] = [];

  for (const ent of store.entities ?? []) {
    if (!ent.id) {
      pushErr('ENTITY_ID_MISSING', 'entities', 'Entity is missing id.');
      continue;
    }
    if (entityById.has(ent.id)) {
      pushErr('ENTITY_ID_DUPLICATE', 'entities', `Duplicate entity id: ${ent.id}`, ent.id);
      continue;
    }
    if (!isValidEntityType(ent.type)) {
      pushErr('ENTITY_TYPE_INVALID', 'entities', `Invalid entity type "${ent.type}"`, ent.id);
    }
    if (!isValidEntityStatus(ent.status)) {
      pushErr('ENTITY_STATUS_INVALID', 'entities', `Invalid entity status "${ent.status}"`, ent.id);
    }
    if (!ent.namespace?.trim() || !ent.external_id?.trim()) {
      pushErr('ENTITY_KEY_EMPTY', 'entities', 'Entity namespace and external_id are required.', ent.id);
    } else {
      const key = makeEntityKey(ent.namespace, ent.external_id);
      if (entityKeySet.has(key)) {
        pushErr(
          'ENTITY_NAMESPACE_KEY_DUPLICATE',
          'entities',
          `Duplicate (namespace, external_id) pair: ${ent.namespace}:${ent.external_id}`,
          ent.id
        );
      } else {
        entityKeySet.add(key);
      }
    }
    entityById.set(ent.id, { type: ent.type, status: ent.status });
    if (ent.status === 'revoked') revokedEntityIds.push(ent.id);
  }

  // 3. Validate aliases (FK -> entities, non-empty alias & source; collisions allowed!)
  const aliasIdSet = new Set<string>();
  for (const al of store.aliases ?? []) {
    if (aliasIdSet.has(al.id)) {
      pushErr('ALIAS_ID_DUPLICATE', 'aliases', `Duplicate alias id: ${al.id}`, al.id);
    }
    aliasIdSet.add(al.id);
    if (!entityById.has(al.entity_id)) {
      pushErr('ALIAS_FK_MISSING', 'aliases', `Alias references missing entity_id: ${al.entity_id}`, al.id);
    }
    if (!al.alias?.trim() || !al.source?.trim()) {
      pushErr('ALIAS_FIELDS_EMPTY', 'aliases', 'Alias text and source are required.', al.id);
    }
  }

  // 4. Validate relationships (PK, FK, uniqueness on (source_id, target_id, type), type matrix)
  const relById = new Map<string, { source_id: string; target_id: string; type: string }>();
  const relTupleSet = new Set<string>();
  const replacedBySources = new Set<string>();

  for (const rel of store.relationships ?? []) {
    if (relById.has(rel.id)) {
      pushErr('REL_ID_DUPLICATE', 'relationships', `Duplicate relationship id: ${rel.id}`, rel.id);
      continue;
    }
    if (!isValidReviewStatus(rel.review_status)) {
      pushErr('REL_REVIEW_STATUS_INVALID', 'relationships', `Invalid review_status "${rel.review_status}"`, rel.id);
    }
    const src = entityById.get(rel.source_id);
    const tgt = entityById.get(rel.target_id);
    if (!src) {
      pushErr('REL_SOURCE_FK_MISSING', 'relationships', `Missing source entity: ${rel.source_id}`, rel.id);
    }
    if (!tgt) {
      pushErr('REL_TARGET_FK_MISSING', 'relationships', `Missing target entity: ${rel.target_id}`, rel.id);
    }

    const rule = relRuleMap.get(rel.type);
    if (!rule) {
      pushErr('REL_TYPE_UNKNOWN', 'relationships', `Unknown relationship type: ${rel.type}`, rel.id);
    } else if (src && tgt) {
      if (!rule.allowed_source_types.includes(src.type)) {
        pushErr(
          'REL_SOURCE_TYPE_DISALLOWED',
          'relationships',
          `Relationship "${rel.type}" disallows source type "${src.type}"`,
          rel.id
        );
      }
      if (!rule.allowed_target_types.includes(tgt.type)) {
        pushErr(
          'REL_TARGET_TYPE_DISALLOWED',
          'relationships',
          `Relationship "${rel.type}" disallows target type "${tgt.type}"`,
          rel.id
        );
      }
      // Guardrail: never allow direct group/campaign -> cve edges without direct cited source
      if (rel.type === 'exploits' && (src.type === 'group' || src.type === 'campaign') && tgt.type === 'cve') {
        const relEv = (store.evidence ?? []).filter((e) => e.relationship_id === rel.id);
        if (relEv.length === 0 || relEv.every((e) => e.method === 'inferred')) {
          pushErr(
            'REL_UNSUPPORTED_GROUP_CVE_LINK',
            'relationships',
            'Direct group/campaign -> CVE exploitation link requires official or analyst evidence, never inferred shared-technique overlap.',
            rel.id
          );
        }
      }
    }

    const tupleKey = makeRelationshipKey(rel.source_id, rel.target_id, rel.type);
    if (relTupleSet.has(tupleKey)) {
      pushErr(
        'REL_UNIQUE_VIOLATION',
        'relationships',
        `Duplicate relationship tuple (${rel.source_id}, ${rel.target_id}, ${rel.type})`,
        rel.id
      );
    } else {
      relTupleSet.add(tupleKey);
    }

    if (rel.type === 'replaced_by') {
      replacedBySources.add(rel.source_id);
    }
    relById.set(rel.id, { source_id: rel.source_id, target_id: rel.target_id, type: rel.type });
  }

  // Warn if any revoked entity has no replaced_by edge
  for (const revId of revokedEntityIds) {
    if (!replacedBySources.has(revId)) {
      pushWarn('REVOKED_MISSING_REPLACEMENT', 'entities', `Revoked entity ${revId} has no replaced_by link.`, revId);
    }
  }

  // 5. Validate evidence (FK -> relationships, method enum, safe URL)
  const evByRel = new Set<string>();
  const evIdSet = new Set<string>();
  for (const ev of store.evidence ?? []) {
    if (evIdSet.has(ev.id)) {
      pushErr('EVIDENCE_ID_DUPLICATE', 'evidence', `Duplicate evidence id: ${ev.id}`, ev.id);
    }
    evIdSet.add(ev.id);
    if (!relById.has(ev.relationship_id)) {
      pushErr('EVIDENCE_FK_MISSING', 'evidence', `Evidence references missing relationship_id: ${ev.relationship_id}`, ev.id);
    } else {
      evByRel.add(ev.relationship_id);
    }
    if (!isValidEvidenceMethod(ev.method)) {
      pushErr('EVIDENCE_METHOD_INVALID', 'evidence', `Invalid evidence method "${ev.method}"`, ev.id);
    }
    if (!sanitizeEvidenceUrl(ev.url)) {
      pushErr('EVIDENCE_URL_UNSAFE', 'evidence', `Evidence URL is invalid or uses a disallowed scheme: ${ev.url}`, ev.id);
    }
    if (!ev.source?.trim()) {
      pushErr('EVIDENCE_SOURCE_MISSING', 'evidence', 'Evidence source label is required.', ev.id);
    }
  }

  for (const rel of store.relationships ?? []) {
    if (rel.review_status === 'approved' && !evByRel.has(rel.id)) {
      pushWarn('APPROVED_REL_NO_EVIDENCE', 'relationships', `Approved relationship ${rel.id} has no evidence attached.`, rel.id);
    }
  }

  // 6. Validate metric_history (FK -> entities)
  const metricIdSet = new Set<string>();
  for (const m of store.metric_history ?? []) {
    if (metricIdSet.has(m.id)) {
      pushErr('METRIC_ID_DUPLICATE', 'metric_history', `Duplicate metric_history id: ${m.id}`, m.id);
    }
    metricIdSet.add(m.id);
    if (!entityById.has(m.entity_id)) {
      pushErr('METRIC_FK_MISSING', 'metric_history', `metric_history references missing entity_id: ${m.entity_id}`, m.id);
    }
    if (!m.metric?.trim()) {
      pushErr('METRIC_NAME_EMPTY', 'metric_history', 'Metric name is required.', m.id);
    }
  }

  // 7. Validate merge_candidates (FK -> entities, distinct pair, status enum)
  for (const mc of store.merge_candidates ?? []) {
    if (!entityById.has(mc.entity_a_id) || !entityById.has(mc.entity_b_id)) {
      pushErr('MERGE_CANDIDATE_FK_MISSING', 'merge_candidates', 'Merge candidate references missing entity.', mc.id);
    }
    if (mc.entity_a_id === mc.entity_b_id) {
      pushErr('MERGE_CANDIDATE_SELF_LOOP', 'merge_candidates', 'Merge candidate cannot pair an entity with itself.', mc.id);
    }
    if (!isValidMergeCandidateStatus(mc.status)) {
      pushErr('MERGE_CANDIDATE_STATUS_INVALID', 'merge_candidates', `Invalid status "${mc.status}"`, mc.id);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    counts: {
      entities: store.entities?.length ?? 0,
      aliases: store.aliases?.length ?? 0,
      relationship_types: store.relationship_types?.length ?? 0,
      relationships: store.relationships?.length ?? 0,
      evidence: store.evidence?.length ?? 0,
      metric_history: store.metric_history?.length ?? 0,
      merge_candidates: store.merge_candidates?.length ?? 0,
    },
  };
}

/**
 * Produces the public GitHub Pages JSON projection:
 * - Excludes is_restricted records across entities, aliases, relationships, evidence
 * - Excludes pending and rejected relationships (and orphaned evidence)
 * - Strips private_notes fields from every record
 * - Omits merge_candidates and change_log entirely from the public artifact
 */
export function buildPublicGraphSnapshot(
  store: KnowledgeGraphStore,
  externalPublicEntityIds?: ReadonlySet<string>
): PublicKnowledgeGraphSnapshot {
  const publicEntities = store.entities
    .filter((e) => !e.is_restricted)
    .map(({ private_notes: _pn, is_restricted: _ir, ...rest }) => rest);
  const publicEntityIds = new Set(publicEntities.map((e) => e.id));
  const isPublicEntityId = (id: string) =>
    publicEntityIds.has(id) || (externalPublicEntityIds?.has(id) ?? false);

  const publicAliases = store.aliases
    .filter((a) => !a.is_restricted && publicEntityIds.has(a.entity_id))
    .map(({ is_restricted: _ir, ...rest }) => rest);

  const publicRelationships = store.relationships
    .filter(
      (r) =>
        !r.is_restricted &&
        r.review_status === 'approved' &&
        isPublicEntityId(r.source_id) &&
        isPublicEntityId(r.target_id)
    )
    .map(({ private_notes: _pn, is_restricted: _ir, ...rest }) => rest);
  const publicRelIds = new Set(publicRelationships.map((r) => r.id));

  const publicEvidence = store.evidence
    .filter((ev) => !ev.is_restricted && publicRelIds.has(ev.relationship_id))
    .map(({ is_restricted: _ir, ...rest }) => rest);

  const publicMetrics = store.metric_history.filter((m) => publicEntityIds.has(m.entity_id));

  return {
    meta: store.meta,
    relationship_types: store.relationship_types,
    entities: publicEntities,
    aliases: publicAliases,
    relationships: publicRelationships,
    evidence: publicEvidence,
    metric_history: publicMetrics,
    raw_snapshots: store.raw_snapshots,
  };
}
