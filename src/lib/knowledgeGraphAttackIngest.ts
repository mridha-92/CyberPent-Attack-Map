import { createHash } from 'node:crypto';
import {
  DEFAULT_RELATIONSHIP_TYPES,
  KNOWLEDGE_GRAPH_SCHEMA_VERSION,
  makeRelationshipKey,
  normalizeAlias,
  sanitizeEvidenceUrl,
} from './knowledgeGraphSchema.ts';
import type { StixBundle, StixObject } from './attackStixNormalizer.ts';
import type { MapDomain } from '../types/attackMap.ts';
import type {
  EntityStatus,
  EntityType,
  GraphAlias,
  GraphEntity,
  GraphEvidence,
  GraphRelationship,
  KnowledgeGraphStore,
  MergeCandidateRecord,
  MetricHistoryRecord,
  RawSnapshotMeta,
} from '../types/knowledgeGraph.ts';

const DOMAIN_SOURCE_NAME: Record<MapDomain, string> = {
  enterprise: 'mitre-attack',
  mobile: 'mitre-mobile-attack',
  ics: 'mitre-ics-attack',
};

const KILL_CHAIN_BY_DOMAIN: Record<MapDomain, string> = {
  enterprise: 'mitre-attack',
  mobile: 'mitre-mobile-attack',
  ics: 'mitre-ics-attack',
};

const STIX_TO_ENTITY_TYPE: Record<string, EntityType> = {
  'x-mitre-tactic': 'tactic',
  'attack-pattern': 'technique',
  'course-of-action': 'mitigation',
  'x-mitre-detection-strategy': 'detection_strategy',
  'intrusion-set': 'group',
  campaign: 'campaign',
  malware: 'malware',
  tool: 'tool',
};

const URL_PATH_BY_TYPE: Record<EntityType, string> = {
  tactic: 'tactics',
  technique: 'techniques',
  sub_technique: 'techniques',
  mitigation: 'mitigations',
  detection_strategy: 'detectionstrategies',
  group: 'groups',
  campaign: 'campaigns',
  malware: 'software',
  tool: 'software',
  cve: 'techniques',
  cwe: 'techniques',
  capec: 'techniques',
  vendor: 'techniques',
  product: 'techniques',
  advisory: 'techniques',
  report: 'techniques',
  case_study: 'techniques',
  indicator: 'techniques',
};

export interface DomainBundleInput {
  domain: MapDomain;
  url: string;
  rawText: string;
  bundle: StixBundle;
  versionHint?: string;
}

function deriveStatus(obj: StixObject): EntityStatus {
  if (obj.revoked === true) return 'revoked';
  if (obj.x_mitre_deprecated === true || obj.deprecated === true) return 'deprecated';
  return 'active';
}

function trimText(raw: string | undefined, maxLen = 200): string {
  if (!raw) return '';
  const cleaned = raw.replace(/\s+/g, ' ').replace(/\(Citation:[^)]*\)/g, '').trim();
  if (cleaned.length <= maxLen) return cleaned;
  const slice = cleaned.slice(0, maxLen);
  const dot = slice.lastIndexOf('. ');
  if (dot > maxLen * 0.45) return slice.slice(0, dot + 1);
  const sp = slice.lastIndexOf(' ');
  return `${slice.slice(0, sp > 0 ? sp : maxLen).trim()}…`;
}

function findExternalRef(
  obj: StixObject,
  preferredDomain: MapDomain,
  fallbackId: string
): { externalId: string; url: string } {
  const refs = obj.external_references ?? [];
  const pref = DOMAIN_SOURCE_NAME[preferredDomain];
  const hit =
    refs.find((r) => r.source_name === pref && r.external_id) ??
    refs.find(
      (r) =>
        (r.source_name === 'mitre-attack' ||
          r.source_name === 'mitre-mobile-attack' ||
          r.source_name === 'mitre-ics-attack') &&
        r.external_id
    );
  const externalId = hit?.external_id?.trim() || fallbackId;
  const entityBaseType = STIX_TO_ENTITY_TYPE[obj.type] ?? 'technique';
  const defaultUrl = `https://attack.mitre.org/${URL_PATH_BY_TYPE[entityBaseType]}/${encodeURIComponent(externalId)}/`;
  const url = (hit?.url && sanitizeEvidenceUrl(hit.url)) || defaultUrl;
  return { externalId, url };
}

function namespaceForType(type: EntityType): string {
  // Grouping technique & sub_technique under one namespace prevents ID collisions
  // while keeping deprecated course-of-action T1174 separate from technique T1174.
  const nsGroup = type === 'sub_technique' ? 'technique' : type;
  return `mitre-attack:${nsGroup}`;
}

function makeEntityId(namespace: string, externalId: string): string {
  return `ent:${namespace}:${externalId.toLowerCase()}`;
}

function makeStableId(prefix: string, rawKey: string): string {
  const digest = createHash('sha256').update(rawKey).digest('hex').slice(0, 16);
  return `${prefix}:${digest}`;
}

/**
 * Ingests official MITRE ATT&CK STIX 2.1 bundles across Enterprise, Mobile, and ICS
 * into the normalized KnowledgeGraphStore.
 * - Keeps active, deprecated, AND revoked objects (linking revoked->replacement via replaced_by).
 * - Never auto-merges entities on name/alias similarity; queues collisions in merge_candidates.
 */
export function buildAttackKnowledgeGraph(
  inputs: DomainBundleInput[],
  options?: { retrievedAt?: string; officialSiteVersion?: string }
): KnowledgeGraphStore {
  const retrievedAt = options?.retrievedAt ?? new Date().toISOString();

  const entityMap = new Map<string, GraphEntity>();
  const aliasKeySet = new Set<string>();
  const aliases: GraphAlias[] = [];
  const relMap = new Map<string, GraphRelationship>();
  const evidenceKeySet = new Set<string>();
  const evidence: GraphEvidence[] = [];
  const metricHistory: MetricHistoryRecord[] = [];
  const rawSnapshots: RawSnapshotMeta[] = [];
  const dataVersions: Record<string, string> = {};

  const pushAlias = (entityId: string, rawAlias: string, source: string) => {
    const alias = rawAlias.trim();
    const norm = normalizeAlias(alias);
    if (!norm) return;
    const key = `${entityId}|${norm}|${source}`;
    if (aliasKeySet.has(key)) return;
    aliasKeySet.add(key);
    aliases.push({
      id: makeStableId('al', key),
      entity_id: entityId,
      alias,
      normalized_alias: norm,
      source,
      created_at: retrievedAt,
    });
  };

  const pushRelWithEvidence = (params: {
    sourceId: string;
    targetId: string;
    type: string;
    sourceLabel: string;
    url: string;
    excerpt: string;
    sourceVersion: string;
    publishedAt: string | null;
  }) => {
    const relKey = makeRelationshipKey(params.sourceId, params.targetId, params.type);
    let rel = relMap.get(relKey);
    if (!rel) {
      rel = {
        id: makeStableId('rel', relKey),
        source_id: params.sourceId,
        target_id: params.targetId,
        type: params.type,
        review_status: 'approved',
        created_at: retrievedAt,
        updated_at: retrievedAt,
      };
      relMap.set(relKey, rel);
    }

    const safeUrl = sanitizeEvidenceUrl(params.url) ?? 'https://attack.mitre.org/';
    const evKey = `${rel.id}|official|${params.sourceLabel}|${safeUrl}`;
    if (evidenceKeySet.has(evKey)) return;
    evidenceKeySet.add(evKey);
    evidence.push({
      id: makeStableId('ev', evKey),
      relationship_id: rel.id,
      method: 'official',
      source: params.sourceLabel,
      url: safeUrl,
      excerpt: trimText(params.excerpt, 200),
      source_version: params.sourceVersion,
      published_at: params.publishedAt,
      retrieved_at: retrievedAt,
    });
  };

  // Process each domain bundle while merging canonical entities across domains by (namespace, external_id)
  for (const input of inputs) {
    const { domain, bundle, rawText, url } = input;
    if (!bundle || bundle.type !== 'bundle' || !Array.isArray(bundle.objects)) {
      throw new Error(`Invalid STIX bundle for domain ${domain}`);
    }

    const collection = bundle.objects.find((o) => o.type === 'x-mitre-collection');
    const version = collection?.x_mitre_version
      ? `v${collection.x_mitre_version.replace(/^v/i, '')}`
      : input.versionHint ?? 'STIX 2.1';
    const publishedAt = collection?.modified ?? collection?.created ?? null;
    const sourceLabel = `MITRE ATT&CK STIX (${domain}) ${version}`;
    dataVersions[`mitre-attack-${domain}`] = version;

    rawSnapshots.push({
      source_id: `mitre-attack-${domain}`,
      source_name: `MITRE ATT&CK ${domain.toUpperCase()} STIX 2.1`,
      url: sanitizeEvidenceUrl(url) ?? url,
      format: 'stix-2.1-json',
      license: 'Apache-2.0 (mitre-attack/attack-stix-data)',
      version,
      sha256: createHash('sha256').update(rawText).digest('hex'),
      byte_length: Buffer.byteLength(rawText, 'utf8'),
      retrieved_at: retrievedAt,
      status: 'ok',
    });

    // Derive authoritative tactic order from x-mitre-matrix.tactic_refs
    const tacticOrderMap = new Map<string, number>();
    const matrices = bundle.objects.filter(
      (o) => o.type === 'x-mitre-matrix' && !o.revoked && !o.x_mitre_deprecated && Array.isArray(o.tactic_refs)
    );
    matrices.sort((a, b) => (b.tactic_refs?.length ?? 0) - (a.tactic_refs?.length ?? 0));
    let ord = 1;
    for (const m of matrices) {
      for (const stixTacId of m.tactic_refs ?? []) {
        if (!tacticOrderMap.has(stixTacId)) {
          tacticOrderMap.set(stixTacId, ord++);
        }
      }
    }

    // Pass 1: Ingest entities (active + deprecated + revoked)
    const stixIdToEntityId = new Map<string, string>();
    const shortnameToTacticEntityId = new Map<string, string>();

    for (const obj of bundle.objects) {
      const baseType = STIX_TO_ENTITY_TYPE[obj.type];
      if (!baseType || !obj.name) continue;

      const { externalId, url: mitreUrl } = findExternalRef(obj, domain, obj.id);
      const isSub =
        obj.type === 'attack-pattern' && (obj.x_mitre_is_subtechnique === true || externalId.includes('.'));
      const entityType: EntityType = isSub ? 'sub_technique' : baseType;
      const namespace = namespaceForType(entityType);
      const entityId = makeEntityId(namespace, externalId);
      const status = deriveStatus(obj);

      const existing = entityMap.get(entityId);
      const orderVal = obj.type === 'x-mitre-tactic' ? tacticOrderMap.get(obj.id) : undefined;

      if (!existing) {
        entityMap.set(entityId, {
          id: entityId,
          type: entityType,
          namespace,
          external_id: externalId,
          name: obj.name,
          status,
          attributes: {
            domains: [domain],
            description: trimText(obj.description, 220),
            url: mitreUrl,
            ...(orderVal !== undefined ? { [`order_${domain}`]: orderVal } : {}),
            ...(obj.x_mitre_platforms?.length ? { platforms: obj.x_mitre_platforms.slice(0, 8) } : {}),
            ...(obj.x_mitre_shortname ? { shortname: obj.x_mitre_shortname } : {}),
            ...(obj.x_mitre_version ? { mitre_version: obj.x_mitre_version } : {}),
            ...(isSub && externalId.includes('.') ? { parent_external_id: externalId.split('.')[0] } : {}),
            ...(publishedAt ? { modified: obj.modified ?? publishedAt } : {}),
          },
          created_at: obj.created ?? retrievedAt,
          updated_at: obj.modified ?? retrievedAt,
        });
      } else {
        // Prefer active status if entity is active in at least one domain
        if (existing.status !== 'active' && status === 'active') {
          existing.status = 'active';
        }
        const domains = Array.isArray(existing.attributes.domains)
          ? (existing.attributes.domains as MapDomain[])
          : [];
        if (!domains.includes(domain)) {
          existing.attributes.domains = [...domains, domain];
        }
        if (orderVal !== undefined) {
          existing.attributes[`order_${domain}`] = orderVal;
        }
      }

      stixIdToEntityId.set(obj.id, entityId);
      if (obj.type === 'x-mitre-tactic' && obj.x_mitre_shortname && status === 'active') {
        shortnameToTacticEntityId.set(obj.x_mitre_shortname, entityId);
      }

      // Store aliases (skip exact match of canonical name; keep all vendor/alternate names)
      const nameNorm = normalizeAlias(obj.name);
      for (const a of obj.aliases ?? []) {
        if (normalizeAlias(a) !== nameNorm) {
          pushAlias(entityId, a, `mitre-attack:${domain}`);
        }
      }
      // Also check x_mitre_aliases if present on campaigns/other SDOs
      const extraAliases = (obj as StixObject & { x_mitre_aliases?: string[] }).x_mitre_aliases;
      if (Array.isArray(extraAliases)) {
        for (const a of extraAliases) {
          if (normalizeAlias(a) !== nameNorm) {
            pushAlias(entityId, a, `mitre-attack:${domain}`);
          }
        }
      }
    }

    // Pass 2: Derive in_tactic edges from kill_chain_phases
    const killChain = KILL_CHAIN_BY_DOMAIN[domain];
    for (const obj of bundle.objects) {
      if (obj.type !== 'attack-pattern') continue;
      const srcEntityId = stixIdToEntityId.get(obj.id);
      if (!srcEntityId) continue;
      const { externalId, url: techUrl } = findExternalRef(obj, domain, obj.id);

      for (const phase of obj.kill_chain_phases ?? []) {
        if (!phase.phase_name) continue;
        if (phase.kill_chain_name && phase.kill_chain_name !== killChain) continue;
        const tacEntityId = shortnameToTacticEntityId.get(phase.phase_name);
        if (!tacEntityId) continue;
        pushRelWithEvidence({
          sourceId: srcEntityId,
          targetId: tacEntityId,
          type: 'in_tactic',
          sourceLabel,
          url: techUrl,
          excerpt: `${externalId} kill_chain_phases includes ${phase.phase_name}.`,
          sourceVersion: version,
          publishedAt,
        });
      }
    }

    // Pass 3: Wire official STIX relationships (uses, mitigates, detects, subtechnique-of, attributed-to, revoked-by)
    for (const obj of bundle.objects) {
      if (obj.type !== 'relationship' || !obj.source_ref || !obj.target_ref || !obj.relationship_type) continue;
      const srcId = stixIdToEntityId.get(obj.source_ref);
      const tgtId = stixIdToEntityId.get(obj.target_ref);
      if (!srcId || !tgtId || srcId === tgtId) continue;

      const srcEnt = entityMap.get(srcId);
      const tgtEnt = entityMap.get(tgtId);
      if (!srcEnt || !tgtEnt) continue;

      let mappedType: string | null = null;
      if (obj.relationship_type === 'uses') mappedType = 'uses';
      else if (obj.relationship_type === 'mitigates') mappedType = 'mitigates';
      else if (obj.relationship_type === 'detects') mappedType = 'detects';
      else if (obj.relationship_type === 'subtechnique-of') mappedType = 'subtechnique_of';
      else if (obj.relationship_type === 'attributed-to') mappedType = 'attributed_to';
      else if (obj.relationship_type === 'revoked-by') mappedType = 'replaced_by';
      if (!mappedType) continue;

      // Guard against occasional deprecated/cross-type STIX anomalies that violate rule matrix
      const rule = DEFAULT_RELATIONSHIP_TYPES.find((r) => r.type === mappedType);
      if (!rule) continue;
      if (!rule.allowed_source_types.includes(srcEnt.type)) continue;
      if (!rule.allowed_target_types.includes(tgtEnt.type)) continue;

      const evUrl =
        (typeof tgtEnt.attributes.url === 'string' && sanitizeEvidenceUrl(tgtEnt.attributes.url)) ||
        (typeof srcEnt.attributes.url === 'string' && sanitizeEvidenceUrl(srcEnt.attributes.url)) ||
        'https://attack.mitre.org/';

      pushRelWithEvidence({
        sourceId: srcId,
        targetId: tgtId,
        type: mappedType,
        sourceLabel,
        url: evUrl,
        excerpt: obj.description || `${srcEnt.external_id} ${mappedType} ${tgtEnt.external_id}`,
        sourceVersion: version,
        publishedAt: obj.modified ?? publishedAt,
      });
    }

    // Pass 4: Record domain-level active catalog metrics in metric_history
    const activeEntities = [...stixIdToEntityId.values()]
      .map((id) => entityMap.get(id))
      .filter((e): e is GraphEntity => e !== undefined && e.status === 'active');
    const tacIds = activeEntities.filter((e) => e.type === 'tactic');
    const metrics: Array<[string, number]> = [
      ['active_tactics', tacIds.length],
      ['active_parent_techniques', activeEntities.filter((e) => e.type === 'technique').length],
      ['active_sub_techniques', activeEntities.filter((e) => e.type === 'sub_technique').length],
      ['active_mitigations', activeEntities.filter((e) => e.type === 'mitigation').length],
      ['active_detection_strategies', activeEntities.filter((e) => e.type === 'detection_strategy').length],
      ['active_groups', activeEntities.filter((e) => e.type === 'group').length],
      ['active_campaigns', activeEntities.filter((e) => e.type === 'campaign').length],
      ['active_software', activeEntities.filter((e) => e.type === 'malware' || e.type === 'tool').length],
    ];
    if (tacIds.length > 0) {
      const anchorId = tacIds[0].id;
      for (const [metric, value] of metrics) {
        metricHistory.push({
          id: makeStableId('mh', `${domain}|${metric}|${version}`),
          entity_id: anchorId,
          metric: `domain_${domain}_${metric}`,
          value,
          version,
          source: sourceLabel,
          recorded_at: retrievedAt,
        });
      }
    }
  }

  // Pass 5: Detect ambiguous alias collisions & exact name matches (NEVER auto-merge!)
  const mergeCandidates: MergeCandidateRecord[] = [];
  const mcKeySet = new Set<string>();
  const pushCandidate = (aId: string, bId: string, reason: string, score: number) => {
    const [x, y] = aId < bId ? [aId, bId] : [bId, aId];
    if (x === y) return;
    const key = `${x}|${y}|${reason}`;
    if (mcKeySet.has(key)) return;
    mcKeySet.add(key);
    mergeCandidates.push({
      id: makeStableId('mc', key),
      entity_a_id: x,
      entity_b_id: y,
      reason,
      similarity_score: score,
      status: 'pending',
      created_at: retrievedAt,
    });
  };

  // Colliding normalized aliases across distinct active entities of the same type
  const aliasBuckets = new Map<string, string[]>();
  for (const al of aliases) {
    const ent = entityMap.get(al.entity_id);
    if (!ent || ent.status !== 'active') continue;
    const bucketKey = `${ent.type}|${al.normalized_alias}`;
    const list = aliasBuckets.get(bucketKey) ?? [];
    if (!list.includes(al.entity_id)) list.push(al.entity_id);
    aliasBuckets.set(bucketKey, list);
  }
  for (const [bucketKey, entityIds] of aliasBuckets.entries()) {
    if (entityIds.length < 2) continue;
    const [, normAlias] = bucketKey.split('|');
    for (let i = 0; i < entityIds.length; i++) {
      for (let j = i + 1; j < entityIds.length; j++) {
        pushCandidate(entityIds[i], entityIds[j], `Shared alias "${normAlias}"`, 0.85);
      }
    }
  }

  // Exact normalized name matches across distinct active groups/campaigns/malware/tools
  const nameBuckets = new Map<string, string[]>();
  for (const ent of entityMap.values()) {
    if (ent.status !== 'active') continue;
    if (!['group', 'campaign', 'malware', 'tool'].includes(ent.type)) continue;
    const k = `${ent.type}|${normalizeAlias(ent.name)}`;
    const list = nameBuckets.get(k) ?? [];
    list.push(ent.id);
    nameBuckets.set(k, list);
  }
  for (const [k, entityIds] of nameBuckets.entries()) {
    if (entityIds.length < 2) continue;
    const [, normName] = k.split('|');
    for (let i = 0; i < entityIds.length; i++) {
      for (let j = i + 1; j < entityIds.length; j++) {
        pushCandidate(entityIds[i], entityIds[j], `Exact name match "${normName}"`, 0.95);
      }
    }
  }

  if (options?.officialSiteVersion) {
    dataVersions['attack-mitre-org'] = options.officialSiteVersion;
  }

  return {
    meta: {
      schema_version: KNOWLEDGE_GRAPH_SCHEMA_VERSION,
      mode: 'github-static-json',
      generated_at: retrievedAt,
      data_versions: dataVersions,
      note: 'Stage 2 full MITRE ATT&CK STIX 2.1 ingestion (active, deprecated, and revoked records preserved; alias collisions queued without auto-merge).',
    },
    relationship_types: DEFAULT_RELATIONSHIP_TYPES,
    entities: Array.from(entityMap.values()).sort((a, b) => a.id.localeCompare(b.id)),
    aliases: aliases.sort((a, b) => a.normalized_alias.localeCompare(b.normalized_alias) || a.entity_id.localeCompare(b.entity_id)),
    relationships: Array.from(relMap.values()).sort((a, b) => a.id.localeCompare(b.id)),
    evidence: evidence.sort((a, b) => a.id.localeCompare(b.id)),
    metric_history: metricHistory,
    merge_candidates: mergeCandidates.sort((a, b) => a.id.localeCompare(b.id)),
    raw_snapshots: rawSnapshots,
    change_log: [],
  };
}
