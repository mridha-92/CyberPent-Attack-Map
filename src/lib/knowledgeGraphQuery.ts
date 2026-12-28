import { normalizeAlias } from './knowledgeGraphSchema.ts';
import type {
  EntityStatus,
  EntityType,
  EvidenceMethod,
  PublicKnowledgeGraphSnapshot,
  ReviewStatus,
} from '../types/knowledgeGraph.ts';
import type {
  CompactAliasEntry,
  KgCompactEdge,
  KgCompactEdgesShard,
  KgCompactEdgeTuple,
  KgConnectionItem,
  KgDetailShard,
  KgEntityDetailPayload,
  KgEntityDetailResult,
  KgExpandedEvidence,
  KgManifest,
  KgNamedPathResponse,
  KgPackedEvidenceTuple,
  KgPathHop,
  KgPathNodeRef,
  KgPathResultItem,
  KgRelatedTechnique,
  KgSearchEntityRow,
  KgSearchIndexShard,
  KgSearchMatch,
  KgSearchOptions,
  KgSearchResult,
  NamedPathId,
} from '../types/kgQuery.ts';

const METHOD_TO_CODE: Record<EvidenceMethod, 0 | 1 | 2> = { official: 0, analyst: 1, inferred: 2 };
const CODE_TO_METHOD: EvidenceMethod[] = ['official', 'analyst', 'inferred'];
const REVIEW_TO_CODE: Record<ReviewStatus, 0 | 1 | 2> = { approved: 0, pending: 1, rejected: 2 };
const CODE_TO_REVIEW: ReviewStatus[] = ['approved', 'pending', 'rejected'];

export const DEFAULT_PAGE_LIMIT = 25;
export const MAX_PAGE_LIMIT = 100;
export const DEFAULT_MAX_PER_STEP = 12;
export const MAX_PER_STEP_CAP = 25;
export const MAX_PATHS_TOTAL = 120;

const METHOD_RANK: Record<EvidenceMethod, number> = {
  official: 3,
  analyst: 2,
  inferred: 1,
};

export function highestReliability(methods: EvidenceMethod[]): EvidenceMethod {
  if (methods.includes('official')) return 'official';
  if (methods.includes('analyst')) return 'analyst';
  return 'inferred';
}

export function clampInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(Math.floor(n), max));
}

export function shardNameForEntityType(type: EntityType): string {
  return type;
}

/**
 * Neutralizes spreadsheet formula injection (OWASP CSV Injection defense)
 * and safely RFC-4180 quotes every cell.
 */
export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return '""';
  let text = Array.isArray(value)
    ? value.map((v) => String(v)).join('; ')
    : String(value);
  // Strip NUL bytes and prefix potentially executable formula starters with apostrophe
  text = text.replace(/\0/g, '');
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  return `"${text.replace(/"/g, '""')}"`;
}

export function exportEntitiesToCsv(rows: KgSearchEntityRow[]): string {
  const headers = [
    'id',
    'type',
    'external_id',
    'name',
    'status',
    'aliases',
    'domains',
    'kev',
    'ransomware_use',
    'epss_score',
    'cvss_v3',
    'rel_count',
    'methods',
  ];
  const lines = [headers.map(csvCell).join(',')];
  for (const r of rows) {
    lines.push(
      [
        r.id,
        r.type,
        r.external_id,
        r.name,
        r.status,
        r.aliases.map((a) => `${a.alias} (${a.source})`).join('; '),
        r.domains,
        r.kev ? 'true' : 'false',
        r.ransomware_use ? 'true' : 'false',
        r.epss_score ?? '',
        r.cvss_v3 ?? '',
        r.rel_count,
        r.methods,
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return lines.join('\r\n') + '\r\n';
}

export function exportConnectionsToCsv(connections: KgConnectionItem[]): string {
  const headers = [
    'relationship_id',
    'direction',
    'relationship_type',
    'peer_type',
    'peer_external_id',
    'peer_name',
    'reliability',
    'review_status',
    'evidence_sources',
    'evidence_urls',
  ];
  const lines = [headers.map(csvCell).join(',')];
  for (const c of connections) {
    lines.push(
      [
        c.relationship_id,
        c.direction,
        c.relationship_type,
        c.peer.type,
        c.peer.external_id,
        c.peer.name,
        c.reliability,
        c.review_status,
        Array.from(new Set(c.evidence.map((e) => e.source))).join('; '),
        Array.from(new Set(c.evidence.map((e) => e.url))).join('; '),
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return lines.join('\r\n') + '\r\n';
}

function getOrAddDictIndex(map: Map<string, number>, list: string[], val: string): number {
  const existing = map.get(val);
  if (existing !== undefined) return existing;
  const idx = list.length;
  map.set(val, idx);
  list.push(val);
  return idx;
}

/**
 * Compiles Stage 2 + Stage 3 sanitized public snapshots into compact, sharded
 * static files suitable for fast GitHub Pages hosting and read-only API serving.
 */
export function buildShardedStaticArtifacts(
  baseAttack: PublicKnowledgeGraphSnapshot,
  vulnDelta: PublicKnowledgeGraphSnapshot,
  rawCombinedBytes: number
): {
  manifest: KgManifest;
  searchIndex: KgSearchIndexShard;
  compactEdges: KgCompactEdgesShard;
  detailShards: Map<string, KgDetailShard>;
} {
  const generatedAt = new Date().toISOString();
  const entities = [...baseAttack.entities, ...vulnDelta.entities];
  const aliases = [...baseAttack.aliases, ...vulnDelta.aliases];
  const relationships = [...baseAttack.relationships, ...vulnDelta.relationships];
  const evidence = [...baseAttack.evidence, ...vulnDelta.evidence];
  const metrics = [...baseAttack.metric_history, ...vulnDelta.metric_history];

  const aliasesByEntity = new Map<string, CompactAliasEntry[]>();
  for (const al of aliases) {
    const list = aliasesByEntity.get(al.entity_id) ?? [];
    list.push({ alias: al.alias, normalized: al.normalized_alias, source: al.source });
    aliasesByEntity.set(al.entity_id, list);
  }

  const metricsByEntity = new Map<string, typeof metrics>();
  const latestEpss = new Map<string, number>();
  const latestCvss = new Map<string, number>();
  for (const m of metrics) {
    const list = metricsByEntity.get(m.entity_id) ?? [];
    list.push(m);
    metricsByEntity.set(m.entity_id, list);
    if (m.metric === 'epss_score' && typeof m.value === 'number') {
      latestEpss.set(m.entity_id, m.value);
    } else if (m.metric === 'cvss_v3' && typeof m.value === 'number') {
      latestCvss.set(m.entity_id, m.value);
    }
  }

  const evidenceByRel = new Map<string, typeof evidence>();
  const byMethod: Record<EvidenceMethod, number> = { official: 0, analyst: 0, inferred: 0 };
  for (const ev of evidence) {
    byMethod[ev.method] = (byMethod[ev.method] ?? 0) + 1;
    const list = evidenceByRel.get(ev.relationship_id) ?? [];
    list.push(ev);
    evidenceByRel.set(ev.relationship_id, list);
  }

  const relCountByEntity = new Map<string, number>();
  const methodsByEntity = new Map<string, Set<EvidenceMethod>>();
  const relIdsByEntity = new Map<string, string[]>();
  const byRelType: Record<string, number> = {};
  const edgeEntityIds: string[] = [];
  const edgeEntityIdxMap = new Map<string, number>();
  const edgeRelTypes: string[] = [];
  const edgeRelTypeIdxMap = new Map<string, number>();
  const compactEdgeTuples: KgCompactEdgeTuple[] = [];

  for (const rel of relationships) {
    byRelType[rel.type] = (byRelType[rel.type] ?? 0) + 1;
    const relEv = evidenceByRel.get(rel.id) ?? [];
    const relMethod = relEv.length > 0 ? highestReliability(relEv.map((e) => e.method)) : 'analyst';

    compactEdgeTuples.push([
      rel.id,
      getOrAddDictIndex(edgeEntityIdxMap, edgeEntityIds, rel.source_id),
      getOrAddDictIndex(edgeEntityIdxMap, edgeEntityIds, rel.target_id),
      getOrAddDictIndex(edgeRelTypeIdxMap, edgeRelTypes, rel.type),
      METHOD_TO_CODE[relMethod],
      REVIEW_TO_CODE[rel.review_status],
    ]);

    for (const eid of [rel.source_id, rel.target_id]) {
      relCountByEntity.set(eid, (relCountByEntity.get(eid) ?? 0) + 1);
      const ms = methodsByEntity.get(eid) ?? new Set<EvidenceMethod>();
      for (const e of relEv) ms.add(e.method);
      if (relEv.length === 0) ms.add(relMethod);
      methodsByEntity.set(eid, ms);

      const rlist = relIdsByEntity.get(eid) ?? [];
      rlist.push(rel.id);
      relIdsByEntity.set(eid, rlist);
    }
  }

  const searchEntities: KgSearchEntityRow[] = [];
  const byType: Partial<Record<EntityType, number>> = {};

  interface ShardBuilder {
    shard: string;
    entity_type: EntityType;
    sources: string[];
    sourceMap: Map<string, number>;
    urls: string[];
    urlMap: Map<string, number>;
    versions: string[];
    versionMap: Map<string, number>;
    retrieved: string[];
    retrievedMap: Map<string, number>;
    entities: Record<string, KgEntityDetailPayload>;
  }
  const shardBuilders = new Map<string, ShardBuilder>();

  const getBuilder = (type: EntityType): ShardBuilder => {
    const name = shardNameForEntityType(type);
    let b = shardBuilders.get(name);
    if (!b) {
      b = {
        shard: name,
        entity_type: type,
        sources: [],
        sourceMap: new Map(),
        urls: [],
        urlMap: new Map(),
        versions: [],
        versionMap: new Map(),
        retrieved: [],
        retrievedMap: new Map(),
        entities: {},
      };
      shardBuilders.set(name, b);
    }
    return b;
  };

  for (const ent of entities) {
    byType[ent.type] = (byType[ent.type] ?? 0) + 1;
    const entAliases = aliasesByEntity.get(ent.id) ?? [];
    const attrs = ent.attributes ?? {};
    const domains = Array.isArray(attrs.domains)
      ? (attrs.domains as unknown[]).map((d) => String(d))
      : [];
    const kev = attrs.kev === true;
    const ransomwareUse = attrs.ransomware_use === true;
    const cvssRaw = latestCvss.get(ent.id) ?? (typeof attrs.cvss_v3 === 'number' ? attrs.cvss_v3 : null);
    const epssRaw = latestEpss.get(ent.id) ?? null;
    const methodSet = methodsByEntity.get(ent.id);
    const methodArr = methodSet
      ? (Array.from(methodSet).sort((a, b) => METHOD_RANK[b] - METHOD_RANK[a]) as EvidenceMethod[])
      : [];
    const shard = shardNameForEntityType(ent.type);

    searchEntities.push({
      id: ent.id,
      type: ent.type,
      namespace: ent.namespace,
      external_id: ent.external_id,
      name: ent.name,
      status: ent.status,
      aliases: entAliases,
      domains,
      kev,
      ransomware_use: ransomwareUse,
      epss_score: epssRaw,
      cvss_v3: cvssRaw,
      rel_count: relCountByEntity.get(ent.id) ?? 0,
      methods: methodArr,
      shard,
    });

    // Pack entity detail + dictionary-deduped evidence tuples for all incident edges
    const b = getBuilder(ent.type);
    const packedEv: KgPackedEvidenceTuple[] = [];
    for (const relId of relIdsByEntity.get(ent.id) ?? []) {
      for (const ev of evidenceByRel.get(relId) ?? []) {
        packedEv.push([
          ev.id,
          ev.relationship_id,
          METHOD_TO_CODE[ev.method],
          getOrAddDictIndex(b.sourceMap, b.sources, ev.source),
          getOrAddDictIndex(b.urlMap, b.urls, ev.url),
          ev.excerpt,
          getOrAddDictIndex(b.versionMap, b.versions, ev.source_version),
          ev.published_at,
          getOrAddDictIndex(b.retrievedMap, b.retrieved, ev.retrieved_at),
        ]);
      }
    }

    b.entities[ent.id] = {
      id: ent.id,
      type: ent.type,
      namespace: ent.namespace,
      external_id: ent.external_id,
      name: ent.name,
      status: ent.status,
      attributes: attrs,
      aliases: entAliases,
      metrics: metricsByEntity.get(ent.id) ?? [],
      evidence: packedEv,
    };
  }

  searchEntities.sort((a, b) => a.type.localeCompare(b.type) || a.external_id.localeCompare(b.external_id));

  const searchIndex: KgSearchIndexShard = {
    schema_version: vulnDelta.meta.schema_version,
    generated_at: generatedAt,
    entities: searchEntities,
  };

  const compactEdges: KgCompactEdgesShard = {
    schema_version: vulnDelta.meta.schema_version,
    generated_at: generatedAt,
    entity_ids: edgeEntityIds,
    rel_types: edgeRelTypes,
    edges: compactEdgeTuples,
  };

  const detailShards = new Map<string, KgDetailShard>();
  const detailFileMeta: KgManifest['files']['detail_shards'] = {};
  let detailBytesTotal = 0;
  for (const [shardName, b] of shardBuilders.entries()) {
    const obj: KgDetailShard = {
      shard: shardName,
      entity_type: b.entity_type,
      sources: b.sources,
      urls: b.urls,
      versions: b.versions,
      retrieved: b.retrieved,
      entities: b.entities,
    };
    const byteLen = Buffer.byteLength(JSON.stringify(obj), 'utf8');
    detailBytesTotal += byteLen;
    detailShards.set(shardName, obj);
    detailFileMeta[shardName] = {
      path: `data/kg/details/${shardName}.json`,
      entity_count: Object.keys(b.entities).length,
      bytes: byteLen,
    };
  }

  const searchIndexBytes = Buffer.byteLength(JSON.stringify(searchIndex), 'utf8');
  const compactEdgesBytes = Buffer.byteLength(JSON.stringify(compactEdges), 'utf8');

  const manifest: KgManifest = {
    meta: {
      schema_version: vulnDelta.meta.schema_version,
      mode: 'github-static-json',
      generated_at: generatedAt,
      data_versions: { ...baseAttack.meta.data_versions, ...vulnDelta.meta.data_versions },
      note: 'Compact sharded public knowledge graph combining ATT&CK v20.2, CISA KEV, FIRST EPSS, CWE, CAPEC, CTID attack_to_cve, and curated case studies. Indicators remain schema-ready only.',
    },
    relationship_types: baseAttack.relationship_types,
    raw_snapshots: [...baseAttack.raw_snapshots, ...vulnDelta.raw_snapshots],
    counts: {
      entities: entities.length,
      aliases: aliases.length,
      relationships: relationships.length,
      evidence: evidence.length,
      metric_history: metrics.length,
      by_type: byType,
      by_relationship_type: byRelType,
      by_method: byMethod,
    },
    files: {
      search_index: 'data/kg/search-index.json',
      compact_edges: 'data/kg/edges-compact.json',
      detail_shards: detailFileMeta,
    },
    sizes: {
      raw_combined_bytes: rawCombinedBytes,
      sharded_total_bytes: searchIndexBytes + compactEdgesBytes + detailBytesTotal,
      search_index_bytes: searchIndexBytes,
      compact_edges_bytes: compactEdgesBytes,
    },
    entity_shard_map_note:
      'Fetch search-index.json for grouped search/table view, edges-compact.json for named-path traversal & map highlights, and only the matching details/<type>.json shard when opening an entity drawer.',
  };

  return { manifest, searchIndex, compactEdges, detailShards };
}

function expandPackedEvidence(shard: KgDetailShard, rows: KgPackedEvidenceTuple[]): KgExpandedEvidence[] {
  return rows.map((p) => ({
    id: p[0],
    relationship_id: p[1],
    method: CODE_TO_METHOD[p[2]] ?? 'official',
    source: shard.sources[p[3]] ?? 'Unknown',
    url: shard.urls[p[4]] ?? '',
    excerpt: p[5],
    source_version: shard.versions[p[6]] ?? '',
    published_at: p[7],
    retrieved_at: shard.retrieved[p[8]] ?? '',
  }));
}

function toNodeRef(row: KgSearchEntityRow): KgPathNodeRef {
  return {
    id: row.id,
    type: row.type,
    external_id: row.external_id,
    name: row.name,
    status: row.status,
  };
}

/**
 * Pure query engine used identically in Node.js (Express API + tests) and
 * in the browser (GitHub Pages static JSON mode with lazy detail shard loading).
 */
export class KnowledgeGraphQueryEngine {
  readonly manifest: KgManifest;
  readonly entityById = new Map<string, KgSearchEntityRow>();
  readonly entitiesByExternalId = new Map<string, KgSearchEntityRow[]>();
  readonly entitiesByNormAlias = new Map<string, KgSearchEntityRow[]>();
  readonly outgoing = new Map<string, KgCompactEdge[]>();
  readonly incoming = new Map<string, KgCompactEdge[]>();
  private readonly detailShardProvider: (shardName: string) => KgDetailShard | null;

  constructor(
    manifest: KgManifest,
    searchIndex: KgSearchIndexShard,
    compactEdges: KgCompactEdgesShard,
    detailShardProvider: (shardName: string) => KgDetailShard | null
  ) {
    this.manifest = manifest;
    this.detailShardProvider = detailShardProvider;

    for (const row of searchIndex.entities) {
      this.entityById.set(row.id, row);
      const extKey = row.external_id.toUpperCase();
      const extList = this.entitiesByExternalId.get(extKey) ?? [];
      extList.push(row);
      this.entitiesByExternalId.set(extKey, extList);

      const seenNorms = new Set<string>();
      for (const al of row.aliases) {
        if (seenNorms.has(al.normalized)) continue;
        seenNorms.add(al.normalized);
        const list = this.entitiesByNormAlias.get(al.normalized) ?? [];
        list.push(row);
        this.entitiesByNormAlias.set(al.normalized, list);
      }
    }

    for (const tuple of compactEdges.edges) {
      const e: KgCompactEdge = {
        id: tuple[0],
        s: compactEdges.entity_ids[tuple[1]] ?? '',
        t: compactEdges.entity_ids[tuple[2]] ?? '',
        y: compactEdges.rel_types[tuple[3]] ?? '',
        m: CODE_TO_METHOD[tuple[4]] ?? 'official',
        r: CODE_TO_REVIEW[tuple[5]] ?? 'approved',
      };
      const outList = this.outgoing.get(e.s) ?? [];
      outList.push(e);
      this.outgoing.set(e.s, outList);

      const inList = this.incoming.get(e.t) ?? [];
      inList.push(e);
      this.incoming.set(e.t, inList);
    }
  }

  resolveEntity(idOrExternalId: string): KgSearchEntityRow | null {
    const direct = this.entityById.get(idOrExternalId);
    if (direct) return direct;
    const byExt = this.entitiesByExternalId.get(idOrExternalId.trim().toUpperCase());
    if (!byExt || byExt.length === 0) return null;
    // Prefer active technique/non-mitigation, then active any, then revoked/deprecated technique over legacy T-ID mitigation
    return (
      byExt.find((r) => r.status === 'active' && (r.type === 'technique' || r.type === 'sub_technique')) ??
      byExt.find((r) => r.status === 'active') ??
      byExt.find((r) => r.type === 'technique' || r.type === 'sub_technique') ??
      byExt[0]
    );
  }

  search(options: KgSearchOptions = {}): KgSearchResult {
    const queryRaw = (options.q ?? '').trim();
    const normQ = normalizeAlias(queryRaw);
    const typeFilter = options.types && options.types.length > 0 ? new Set<EntityType>(options.types) : null;
    const methodFilter = options.methods && options.methods.length > 0 ? new Set<EvidenceMethod>(options.methods) : null;
    const reviewFilter =
      options.reviewStatus && options.reviewStatus.length > 0 ? new Set<ReviewStatus>(options.reviewStatus) : null;
    const statusFilter = options.status && options.status.length > 0 ? new Set<EntityStatus>(options.status) : null;
    const kevOnly = options.kevOnly === true;

    const page = clampInt(options.page, 1, 1, 10000);
    const limit = clampInt(options.limit, DEFAULT_PAGE_LIMIT, 1, MAX_PAGE_LIMIT);

    // Public snapshot only holds approved edges; if caller excludes approved, return empty cleanly.
    if (reviewFilter && !reviewFilter.has('approved')) {
      return {
        query: queryRaw,
        page,
        limit,
        total: 0,
        total_pages: 0,
        capped: false,
        items: [],
        grouped: {},
        collision_aliases: [],
      };
    }

    const matches: KgSearchMatch[] = [];
    const aliasHitMap = new Map<string, Set<string>>();

    for (const row of this.entityById.values()) {
      if (typeFilter && !typeFilter.has(row.type)) continue;
      if (statusFilter && !statusFilter.has(row.status)) continue;
      if (kevOnly && !row.kev) continue;
      if (methodFilter && row.rel_count > 0 && !row.methods.some((m) => methodFilter.has(m))) continue;
      if (methodFilter && row.rel_count === 0) continue;

      if (!normQ) {
        matches.push({
          entity: row,
          match_field: 'external_id',
          matched_aliases: [],
          score: row.kev ? 90 : row.status === 'active' ? 50 : 20,
        });
        continue;
      }

      const extNorm = row.external_id.toLowerCase();
      const nameNorm = row.name.toLowerCase();
      const matchedAliases = row.aliases.filter((a) => a.normalized.includes(normQ));

      let score = 0;
      let field: KgSearchMatch['match_field'] = 'name';
      if (extNorm === normQ) {
        score = 100;
        field = 'external_id';
      } else if (row.aliases.some((a) => a.normalized === normQ)) {
        score = 95;
        field = 'alias';
      } else if (extNorm.startsWith(normQ)) {
        score = 88;
        field = 'external_id';
      } else if (nameNorm === normQ) {
        score = 86;
        field = 'name';
      } else if (nameNorm.startsWith(normQ)) {
        score = 72;
        field = 'name';
      } else if (matchedAliases.length > 0) {
        score = 68;
        field = 'alias';
      } else if (extNorm.includes(normQ)) {
        score = 60;
        field = 'external_id';
      } else if (nameNorm.includes(normQ)) {
        score = 50;
        field = 'name';
      }

      if (score === 0) continue;
      if (row.status === 'active') score += 3;
      if (row.kev) score += 2;

      for (const ma of matchedAliases) {
        const bucket = aliasHitMap.get(ma.normalized) ?? new Set<string>();
        bucket.add(row.id);
        aliasHitMap.set(ma.normalized, bucket);
      }

      matches.push({
        entity: row,
        match_field: field,
        matched_aliases: matchedAliases,
        score,
      });
    }

    matches.sort(
      (a, b) =>
        b.score - a.score ||
        b.entity.rel_count - a.entity.rel_count ||
        a.entity.external_id.localeCompare(b.entity.external_id)
    );

    const total = matches.length;
    const totalPages = Math.ceil(total / limit);
    const offset = (page - 1) * limit;
    const items = matches.slice(offset, offset + limit);

    const grouped: Partial<Record<EntityType, KgSearchMatch[]>> = {};
    for (const item of items) {
      const bucket = grouped[item.entity.type] ?? [];
      bucket.push(item);
      grouped[item.entity.type] = bucket;
    }

    const collisionAliases = Array.from(aliasHitMap.entries())
      .filter(([, ids]) => ids.size > 1)
      .map(([normalized_alias, ids]) => ({
        normalized_alias,
        count: ids.size,
        entity_ids: Array.from(ids).sort(),
      }));

    return {
      query: queryRaw,
      page,
      limit,
      total,
      total_pages: totalPages,
      capped: total > items.length,
      items,
      grouped,
      collision_aliases: collisionAliases,
    };
  }

  getEntityDetail(
    idOrExternalId: string,
    options: { methods?: EvidenceMethod[]; page?: number; limit?: number } = {}
  ): KgEntityDetailResult | null {
    const entity = this.resolveEntity(idOrExternalId);
    if (!entity) return null;

    const shard = this.detailShardProvider(entity.shard);
    const payload = shard?.entities[entity.id];
    const expandedByRel = new Map<string, KgExpandedEvidence[]>();
    if (shard && payload) {
      for (const ev of expandPackedEvidence(shard, payload.evidence)) {
        const list = expandedByRel.get(ev.relationship_id) ?? [];
        list.push(ev);
        expandedByRel.set(ev.relationship_id, list);
      }
    }

    const methodFilter = options.methods && options.methods.length > 0 ? new Set<EvidenceMethod>(options.methods) : null;
    const page = clampInt(options.page, 1, 1, 10000);
    const limit = clampInt(options.limit, 50, 1, MAX_PAGE_LIMIT);

    const allConnections: KgConnectionItem[] = [];
    const replacements: KgSearchEntityRow[] = [];

    const pushEdge = (edge: KgCompactEdge, direction: 'outgoing' | 'incoming') => {
      const peerId = direction === 'outgoing' ? edge.t : edge.s;
      const peer = this.entityById.get(peerId);
      if (!peer) return;
      const relEvidence = expandedByRel.get(edge.id) ?? [];
      const filteredEvidence = methodFilter
        ? relEvidence.filter((ev) => methodFilter.has(ev.method))
        : relEvidence;
      if (methodFilter && filteredEvidence.length === 0 && !methodFilter.has(edge.m)) return;

      const reliability =
        filteredEvidence.length > 0
          ? highestReliability(filteredEvidence.map((e) => e.method))
          : edge.m;

      if (direction === 'outgoing' && edge.y === 'replaced_by') {
        replacements.push(peer);
      }

      allConnections.push({
        relationship_id: edge.id,
        relationship_type: edge.y,
        direction,
        review_status: edge.r,
        reliability,
        peer,
        evidence: filteredEvidence,
      });
    };

    for (const e of this.outgoing.get(entity.id) ?? []) pushEdge(e, 'outgoing');
    for (const e of this.incoming.get(entity.id) ?? []) pushEdge(e, 'incoming');

    allConnections.sort(
      (a, b) =>
        METHOD_RANK[b.reliability] - METHOD_RANK[a.reliability] ||
        a.peer.type.localeCompare(b.peer.type) ||
        a.peer.external_id.localeCompare(b.peer.external_id)
    );

    const total = allConnections.length;
    const totalPages = Math.ceil(total / limit);
    const offset = (page - 1) * limit;
    const slice = allConnections.slice(offset, offset + limit);

    const byType: Partial<Record<EntityType, KgConnectionItem[]>> = {};
    for (const conn of slice) {
      const bucket = byType[conn.peer.type] ?? [];
      bucket.push(conn);
      byType[conn.peer.type] = bucket;
    }

    return {
      entity,
      attributes: payload?.attributes ?? {},
      aliases: payload?.aliases ?? entity.aliases,
      metrics: payload?.metrics ?? [],
      replacements,
      connections_total: total,
      connections_by_type: byType,
      page,
      limit,
      total_pages: totalPages,
    };
  }

  /**
   * Traces one of the three named paths with strict per-step caps and pagination.
   * Never fabricates group -> CVE edges from shared techniques.
   */
  traceNamedPath(
    pathId: NamedPathId,
    startIdOrExtId: string,
    options: { methods?: EvidenceMethod[]; maxPerStep?: number; page?: number; limit?: number } = {}
  ): KgNamedPathResponse | null {
    const start = this.resolveEntity(startIdOrExtId);
    if (!start) return null;

    const methodFilter = options.methods && options.methods.length > 0 ? new Set<EvidenceMethod>(options.methods) : null;
    const maxPerStep = clampInt(options.maxPerStep, DEFAULT_MAX_PER_STEP, 1, MAX_PER_STEP_CAP);
    const page = clampInt(options.page, 1, 1, 10000);
    const limit = clampInt(options.limit, DEFAULT_PAGE_LIMIT, 1, MAX_PAGE_LIMIT);

    const allowEdge = (e: KgCompactEdge) => !methodFilter || methodFilter.has(e.m);
    const allPaths: KgPathResultItem[] = [];
    let truncated = false;

    const pushPath = (routeKind: 'direct' | 'indirect', nodeIds: string[], hops: KgPathHop[]) => {
      if (allPaths.length >= MAX_PATHS_TOTAL) {
        truncated = true;
        return false;
      }
      const nodes = nodeIds.map((id) => this.entityById.get(id)).filter((x): x is KgSearchEntityRow => Boolean(x));
      if (nodes.length !== nodeIds.length) return true;
      allPaths.push({
        route_kind: routeKind,
        reliability: highestReliability(hops.map((h) => h.reliability)),
        nodes: nodes.map(toNodeRef),
        hops,
      });
      return true;
    };

    let label = '';
    let disclaimer: string | null = null;

    if (pathId === 'cve-to-mitigation') {
      label = 'CVE → Technique → Mitigation';
      if (start.type !== 'cve') {
        disclaimer = `Expected a CVE starting entity; received "${start.type}".`;
      } else {
        // 1. Direct CTID CVE --exploits--> Technique <--mitigates-- Mitigation
        const directTechEdges = (this.outgoing.get(start.id) ?? [])
          .filter((e) => e.y === 'exploits' && allowEdge(e))
          .slice(0, maxPerStep);
        for (const techEdge of directTechEdges) {
          const mitEdges = (this.incoming.get(techEdge.t) ?? [])
            .filter((e) => e.y === 'mitigates' && allowEdge(e))
            .slice(0, maxPerStep);
          for (const mitEdge of mitEdges) {
            if (
              !pushPath(
                'direct',
                [start.id, techEdge.t, mitEdge.s],
                [
                  {
                    relationship_id: techEdge.id,
                    relationship_type: techEdge.y,
                    direction: 'outgoing',
                    from_id: start.id,
                    to_id: techEdge.t,
                    reliability: techEdge.m,
                  },
                  {
                    relationship_id: mitEdge.id,
                    relationship_type: mitEdge.y,
                    direction: 'incoming',
                    from_id: techEdge.t,
                    to_id: mitEdge.s,
                    reliability: mitEdge.m,
                  },
                ]
              )
            ) {
              break;
            }
          }
          if (truncated) break;
        }

        // 2. Indirect official taxonomy chain: CVE -> CWE -> CAPEC -> Technique <- Mitigation
        if (!truncated) {
          const cweEdges = (this.outgoing.get(start.id) ?? [])
            .filter((e) => e.y === 'has_weakness' && allowEdge(e))
            .slice(0, maxPerStep);
          for (const cweEdge of cweEdges) {
            const capecEdges = (this.outgoing.get(cweEdge.t) ?? [])
              .filter((e) => e.y === 'maps_to_pattern' && allowEdge(e))
              .slice(0, maxPerStep);
            for (const capecEdge of capecEdges) {
              const techEdges = (this.outgoing.get(capecEdge.t) ?? [])
                .filter((e) => e.y === 'maps_to_pattern' && allowEdge(e))
                .slice(0, maxPerStep);
              for (const techEdge of techEdges) {
                const mitEdges = (this.incoming.get(techEdge.t) ?? [])
                  .filter((e) => e.y === 'mitigates' && allowEdge(e))
                  .slice(0, Math.min(maxPerStep, 6));
                for (const mitEdge of mitEdges) {
                  if (
                    !pushPath(
                      'indirect',
                      [start.id, cweEdge.t, capecEdge.t, techEdge.t, mitEdge.s],
                      [
                        {
                          relationship_id: cweEdge.id,
                          relationship_type: cweEdge.y,
                          direction: 'outgoing',
                          from_id: start.id,
                          to_id: cweEdge.t,
                          reliability: cweEdge.m,
                        },
                        {
                          relationship_id: capecEdge.id,
                          relationship_type: capecEdge.y,
                          direction: 'outgoing',
                          from_id: cweEdge.t,
                          to_id: capecEdge.t,
                          reliability: capecEdge.m,
                        },
                        {
                          relationship_id: techEdge.id,
                          relationship_type: techEdge.y,
                          direction: 'outgoing',
                          from_id: capecEdge.t,
                          to_id: techEdge.t,
                          reliability: techEdge.m,
                        },
                        {
                          relationship_id: mitEdge.id,
                          relationship_type: mitEdge.y,
                          direction: 'incoming',
                          from_id: techEdge.t,
                          to_id: mitEdge.s,
                          reliability: mitEdge.m,
                        },
                      ]
                    )
                  ) {
                    break;
                  }
                }
                if (truncated) break;
              }
              if (truncated) break;
            }
            if (truncated) break;
          }
        }
        disclaimer =
          'Indirect CWE→CAPEC→ATT&CK paths reflect official taxonomy mappings, not proof that a specific threat group exploits this CVE.';
      }
    } else if (pathId === 'group-to-mitigation') {
      label = 'Group → Technique → Mitigation';
      if (start.type !== 'group') {
        disclaimer = `Expected a group starting entity; received "${start.type}".`;
      } else {
        const useEdges = (this.outgoing.get(start.id) ?? [])
          .filter((e) => {
            if (e.y !== 'uses' || !allowEdge(e)) return false;
            const tgt = this.entityById.get(e.t);
            return tgt && (tgt.type === 'technique' || tgt.type === 'sub_technique');
          })
          .slice(0, maxPerStep);
        for (const uEdge of useEdges) {
          const mitEdges = (this.incoming.get(uEdge.t) ?? [])
            .filter((e) => e.y === 'mitigates' && allowEdge(e))
            .slice(0, maxPerStep);
          for (const mEdge of mitEdges) {
            if (
              !pushPath(
                'direct',
                [start.id, uEdge.t, mEdge.s],
                [
                  {
                    relationship_id: uEdge.id,
                    relationship_type: uEdge.y,
                    direction: 'outgoing',
                    from_id: start.id,
                    to_id: uEdge.t,
                    reliability: uEdge.m,
                  },
                  {
                    relationship_id: mEdge.id,
                    relationship_type: mEdge.y,
                    direction: 'incoming',
                    from_id: uEdge.t,
                    to_id: mEdge.s,
                    reliability: mEdge.m,
                  },
                ]
              )
            ) {
              break;
            }
          }
          if (truncated) break;
        }
      }
    } else if (pathId === 'malware-to-detection') {
      label = 'Malware → Technique → Detection Strategy';
      if (start.type !== 'malware' && start.type !== 'tool') {
        disclaimer = `Expected a malware (or tool) starting entity; received "${start.type}".`;
      } else {
        const useEdges = (this.outgoing.get(start.id) ?? [])
          .filter((e) => {
            if (e.y !== 'uses' || !allowEdge(e)) return false;
            const tgt = this.entityById.get(e.t);
            return tgt && (tgt.type === 'technique' || tgt.type === 'sub_technique');
          })
          .slice(0, maxPerStep);
        for (const uEdge of useEdges) {
          const detEdges = (this.incoming.get(uEdge.t) ?? [])
            .filter((e) => e.y === 'detects' && allowEdge(e))
            .slice(0, maxPerStep);
          for (const dEdge of detEdges) {
            if (
              !pushPath(
                'direct',
                [start.id, uEdge.t, dEdge.s],
                [
                  {
                    relationship_id: uEdge.id,
                    relationship_type: uEdge.y,
                    direction: 'outgoing',
                    from_id: start.id,
                    to_id: uEdge.t,
                    reliability: uEdge.m,
                  },
                  {
                    relationship_id: dEdge.id,
                    relationship_type: dEdge.y,
                    direction: 'incoming',
                    from_id: uEdge.t,
                    to_id: dEdge.s,
                    reliability: dEdge.m,
                  },
                ]
              )
            ) {
              break;
            }
          }
          if (truncated) break;
        }
      }
    }

    const total = allPaths.length;
    const totalPages = Math.ceil(total / limit);
    const offset = (page - 1) * limit;
    return {
      path_id: pathId,
      label,
      start_entity: toNodeRef(start),
      disclaimer,
      max_per_step: maxPerStep,
      page,
      limit,
      total,
      total_pages: totalPages,
      truncated,
      paths: allPaths.slice(offset, offset + limit),
    };
  }

  /**
   * Returns ATT&CK techniques & sub-techniques connected to any entity (0–3 hops)
   * so selecting any entity highlights related techniques on the radial map.
   */
  getRelatedTechniques(idOrExternalId: string, maxResults = 60): KgRelatedTechnique[] {
    const start = this.resolveEntity(idOrExternalId);
    if (!start) return [];

    const out = new Map<string, KgRelatedTechnique>();
    const addTech = (row: KgSearchEntityRow, hops: number, reliability: EvidenceMethod, via: string) => {
      if (row.type !== 'technique' && row.type !== 'sub_technique') return;
      const prev = out.get(row.id);
      if (prev && prev.hops <= hops) return;
      out.set(row.id, {
        entity_id: row.id,
        external_id: row.external_id,
        name: row.name,
        hops,
        reliability,
        via_relationship: via,
      });
    };

    if (start.type === 'technique' || start.type === 'sub_technique') {
      addTech(start, 0, 'official', 'self');
    }

    const frontier: Array<{ id: string; hops: number }> = [{ id: start.id, hops: 0 }];
    const visited = new Set<string>([start.id]);

    while (frontier.length > 0 && out.size < maxResults) {
      const curr = frontier.shift()!;
      if (curr.hops >= 3) continue;

      const edges = [
        ...(this.outgoing.get(curr.id) ?? []).map((e) => ({ e, peerId: e.t })),
        ...(this.incoming.get(curr.id) ?? []).map((e) => ({ e, peerId: e.s })),
      ];
      for (const { e, peerId } of edges) {
        if (out.size >= maxResults) break;
        const peer = this.entityById.get(peerId);
        if (!peer) continue;
        if (peer.type === 'technique' || peer.type === 'sub_technique') {
          addTech(peer, curr.hops + 1, e.m, e.y);
          continue;
        }
        // Only traverse tight semantic bridges to avoid exploding across vendors/products
        if (
          !visited.has(peerId) &&
          (peer.type === 'cwe' || peer.type === 'capec' || peer.type === 'cve') &&
          curr.hops < 2
        ) {
          visited.add(peerId);
          frontier.push({ id: peerId, hops: curr.hops + 1 });
        }
      }
    }

    return Array.from(out.values()).sort((a, b) => a.hops - b.hops || a.external_id.localeCompare(b.external_id));
  }
}
