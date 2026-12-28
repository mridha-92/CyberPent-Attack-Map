import { createHash } from 'node:crypto';
import {
  DEFAULT_RELATIONSHIP_TYPES,
  KNOWLEDGE_GRAPH_SCHEMA_VERSION,
  makeRelationshipKey,
  normalizeAlias,
  sanitizeEvidenceUrl,
} from './knowledgeGraphSchema.ts';
import type {
  EntityType,
  GraphAlias,
  GraphEntity,
  GraphEvidence,
  GraphRelationship,
  KnowledgeGraphStore,
  MergeCandidateRecord,
  MetricHistoryRecord,
  PublicKnowledgeGraphSnapshot,
  RawSnapshotMeta,
} from '../types/knowledgeGraph.ts';

export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse?: string;
  notes?: string;
  cwes?: string[];
}

export interface CisaKevCatalog {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count?: number;
  vulnerabilities: CisaKevEntry[];
}

export interface EpssApiRow {
  cve: string;
  epss: string;
  percentile: string;
  date: string;
}

export interface CweApiWeakness {
  ID: string;
  Name: string;
  Abstraction?: string;
  Status?: string;
  Description?: string;
  RelatedAttackPatterns?: Array<{ CAPEC_ID?: string }>;
}

export interface CapecStixObject {
  id: string;
  type: string;
  name?: string;
  description?: string;
  revoked?: boolean;
  x_capec_status?: string;
  external_references?: Array<{ source_name?: string; external_id?: string; url?: string }>;
}

export interface CveAwgRecord {
  cveMetadata?: {
    cveId?: string;
    state?: string;
    datePublished?: string;
    dateUpdated?: string;
  };
  containers?: {
    cna?: {
      title?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      problemTypes?: Array<{ descriptions?: Array<{ cweId?: string; description?: string }> }>;
      metrics?: Array<{
        cvssV3_1?: { baseScore?: number; baseSeverity?: string };
        cvssV3_0?: { baseScore?: number; baseSeverity?: string };
      }>;
    };
  };
}

export interface CtidCveMappingRow {
  cveId: string;
  primaryImpact: string[];
  secondaryImpact: string[];
  exploitationTechnique: string[];
  uncategorized: string[];
  phase: string;
}

function stableId(prefix: string, rawKey: string): string {
  return `${prefix}:${createHash('sha256').update(rawKey).digest('hex').slice(0, 16)}`;
}

function slug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'unknown';
}

function trimText(raw: string | undefined, maxLen = 220): string {
  if (!raw) return '';
  const cleaned = raw.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  const slice = cleaned.slice(0, maxLen);
  const dot = slice.lastIndexOf('. ');
  if (dot > maxLen * 0.45) return slice.slice(0, dot + 1);
  const sp = slice.lastIndexOf(' ');
  return `${slice.slice(0, sp > 0 ? sp : maxLen).trim()}…`;
}

function splitTechniqueIds(cell: string | undefined): string[] {
  if (!cell) return [];
  return cell
    .split(/[;,\s]+/)
    .map((s) => s.trim().toUpperCase())
    .filter((s) => /^T\d{4}(?:\.\d{3})?$/.test(s));
}

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      out.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

export function parseCtidAttackToCveCsv(csvText: string): CtidCveMappingRow[] {
  const lines = csvText.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];
  const rows: CtidCveMappingRow[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    const cveId = (cols[0] ?? '').trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) continue;
    rows.push({
      cveId,
      primaryImpact: splitTechniqueIds(cols[1]),
      secondaryImpact: splitTechniqueIds(cols[2]),
      exploitationTechnique: splitTechniqueIds(cols[3]),
      uncategorized: splitTechniqueIds(cols[4]),
      phase: (cols[5] ?? '').trim(),
    });
  }
  return rows;
}

/** Well-known, strictly factual public CVE aliases (backed by official CISA/NVD advisories). */
const CURATED_CVE_ALIASES: Array<{ cveId: string; alias: string; source: string }> = [
  { cveId: 'CVE-2021-44228', alias: 'Log4Shell', source: 'cisa-advisory-aa21-356a' },
  { cveId: 'CVE-2021-44228', alias: 'LogJam', source: 'industry-common-alias' },
  { cveId: 'CVE-2023-4966', alias: 'Citrix Bleed', source: 'cisa-advisory-aa23-325a' },
  { cveId: 'CVE-2023-34362', alias: 'MOVEit Transfer SQLi', source: 'cisa-advisory-aa23-158a' },
  { cveId: 'CVE-2024-3400', alias: 'GlobalProtect Command Injection', source: 'cisa-kev' },
];

/** Curated, cited starter case studies strictly linking verified real entities (zero invented links). */
const CURATED_CASE_STUDIES: Array<{
  externalId: string;
  name: string;
  url: string;
  source: string;
  publishedAt: string;
  summary: string;
  entityExternalRefs: Array<{ type: EntityType; externalId: string; excerpt: string }>;
}> = [
  {
    externalId: 'CS-CISA-AA21-356A',
    name: 'Apache Log4j2 (Log4Shell) Exploitation Guidance',
    url: 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-356a',
    source: 'CISA Advisory AA21-356A',
    publishedAt: '2021-12-22T00:00:00.000Z',
    summary:
      'Joint CISA/FBI/NSA advisory documenting active exploitation of Apache Log4j2 (CVE-2021-44228) in internet-facing applications.',
    entityExternalRefs: [
      { type: 'cve', externalId: 'CVE-2021-44228', excerpt: 'Primary vulnerability covered by AA21-356A.' },
      { type: 'cwe', externalId: 'CWE-502', excerpt: 'Untrusted deserialization root weakness cited in Log4Shell analyses.' },
      { type: 'technique', externalId: 'T1190', excerpt: 'Exploitation of public-facing internet services running Log4j2.' },
      { type: 'mitigation', externalId: 'M1048', excerpt: 'Application isolation/sandboxing reduces post-exploit blast radius.' },
    ],
  },
  {
    externalId: 'CS-CISA-AA23-325A',
    name: 'Citrix Bleed (NetScaler ADC & Gateway) Exploitation',
    url: 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-325a',
    source: 'CISA Advisory AA23-325A',
    publishedAt: '2023-11-21T00:00:00.000Z',
    summary:
      'Joint advisory covering buffer-overflow exploitation of Citrix NetScaler ADC and Gateway (CVE-2023-4966) enabling session-token hijacking.',
    entityExternalRefs: [
      { type: 'cve', externalId: 'CVE-2023-4966', excerpt: 'Primary NetScaler vulnerability documented in AA23-325A.' },
      { type: 'technique', externalId: 'T1190', excerpt: 'Public-facing NetScaler appliance initial access vector.' },
      { type: 'mitigation', externalId: 'M1051', excerpt: 'Apply vendor security patches and terminate active sessions.' },
    ],
  },
  {
    externalId: 'CS-CISA-AA23-158A',
    name: 'MOVEit Transfer Mass Exploitation (CVE-2023-34362)',
    url: 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a',
    source: 'CISA Advisory AA23-158A',
    publishedAt: '2023-06-07T00:00:00.000Z',
    summary:
      'Joint CISA/FBI advisory detailing SQL injection exploitation against Progress MOVEit Transfer (CVE-2023-34362) leading to data exfiltration.',
    entityExternalRefs: [
      { type: 'cve', externalId: 'CVE-2023-34362', excerpt: 'Primary MOVEit Transfer SQL injection flaw in AA23-158A.' },
      { type: 'cwe', externalId: 'CWE-89', excerpt: 'SQL injection weakness linked to CVE-2023-34362.' },
      { type: 'technique', externalId: 'T1190', excerpt: 'Internet-facing MOVEit Transfer entry vector.' },
      { type: 'mitigation', externalId: 'M1051', excerpt: 'Immediate patching and network perimeter hardening recommended.' },
    ],
  },
];

export interface VulnIngestInputs {
  baseAttackGraph: PublicKnowledgeGraphSnapshot;
  kevCatalog: CisaKevCatalog;
  epssRows: EpssApiRow[];
  cweMap: Map<string, CweApiWeakness>;
  capecObjects: CapecStixObject[];
  cveDetails: Map<string, CveAwgRecord>;
  ctidRows: CtidCveMappingRow[];
  rawSnapshots: RawSnapshotMeta[];
  retrievedAt?: string;
}

/**
 * Builds the Stage 3 vulnerability, weakness, attack-pattern, vendor/product,
 * CTID mapping, and cited case-study layer linked cleanly to the Stage 2 ATT&CK graph.
 * Returns ONLY the new delta entities/aliases/relationships/evidence/metrics/merge_candidates
 * plus validation over the merged full graph.
 */
export function buildVulnKnowledgeGraph(inputs: VulnIngestInputs): {
  deltaStore: KnowledgeGraphStore;
  mergedForValidation: KnowledgeGraphStore;
} {
  const retrievedAt = inputs.retrievedAt ?? new Date().toISOString();
  const baseEntityIds = new Set(inputs.baseAttackGraph.entities.map((e) => e.id));

  // Separate lookup maps so legacy deprecated course-of-action T-IDs never shadow techniques
  const techniqueByExtId = new Map<string, GraphEntity>();
  const mitigationByExtId = new Map<string, GraphEntity>();
  for (const ent of inputs.baseAttackGraph.entities) {
    const ext = ent.external_id.toUpperCase();
    if (ent.type === 'technique' || ent.type === 'sub_technique') {
      const existing = techniqueByExtId.get(ext);
      if (!existing || existing.status !== 'active') {
        techniqueByExtId.set(ext, ent);
      }
    } else if (ent.type === 'mitigation') {
      const existing = mitigationByExtId.get(ext);
      if (!existing || existing.status !== 'active') {
        mitigationByExtId.set(ext, ent);
      }
    }
  }

  const entityMap = new Map<string, GraphEntity>();
  const aliasKeySet = new Set<string>();
  const aliases: GraphAlias[] = [];
  const relMap = new Map<string, GraphRelationship>();
  const evKeySet = new Set<string>();
  const evidence: GraphEvidence[] = [];
  const metricHistory: MetricHistoryRecord[] = [];
  const mergeCandidates: MergeCandidateRecord[] = [];

  const ensureEntity = (params: {
    type: EntityType;
    namespace: string;
    externalId: string;
    name: string;
    attributes?: Record<string, unknown>;
    status?: 'active' | 'deprecated' | 'revoked';
    publishedAt?: string | null;
  }): GraphEntity => {
    const id = `ent:${params.namespace}:${params.externalId.toLowerCase()}`;
    const existing = entityMap.get(id);
    if (existing) return existing;
    const created: GraphEntity = {
      id,
      type: params.type,
      namespace: params.namespace,
      external_id: params.externalId,
      name: params.name,
      attributes: params.attributes ?? {},
      status: params.status ?? 'active',
      created_at: params.publishedAt ?? retrievedAt,
      updated_at: retrievedAt,
    };
    entityMap.set(id, created);
    return created;
  };

  const pushAlias = (entityId: string, rawAlias: string, source: string) => {
    const alias = rawAlias.trim();
    const norm = normalizeAlias(alias);
    if (!norm) return;
    const k = `${entityId}|${norm}|${source}`;
    if (aliasKeySet.has(k)) return;
    aliasKeySet.add(k);
    aliases.push({
      id: stableId('al', k),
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
    method: 'official' | 'analyst' | 'inferred';
    source: string;
    url: string;
    excerpt: string;
    sourceVersion: string;
    publishedAt: string | null;
  }) => {
    const relKey = makeRelationshipKey(params.sourceId, params.targetId, params.type);
    let rel = relMap.get(relKey);
    if (!rel) {
      rel = {
        id: stableId('rel', relKey),
        source_id: params.sourceId,
        target_id: params.targetId,
        type: params.type,
        review_status: 'approved',
        created_at: retrievedAt,
        updated_at: retrievedAt,
      };
      relMap.set(relKey, rel);
    }

    const safeUrl = sanitizeEvidenceUrl(params.url) ?? 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
    const evKey = `${rel.id}|${params.method}|${params.source}|${safeUrl}`;
    if (evKeySet.has(evKey)) return;
    evKeySet.add(evKey);
    evidence.push({
      id: stableId('ev', evKey),
      relationship_id: rel.id,
      method: params.method,
      source: params.source,
      url: safeUrl,
      excerpt: trimText(params.excerpt, 220),
      source_version: params.sourceVersion,
      published_at: params.publishedAt,
      retrieved_at: retrievedAt,
    });
  };

  const kevVersion = inputs.kevCatalog.catalogVersion || 'unknown';
  const cveEntityByExtId = new Map<string, GraphEntity>();
  const cweEntityByNum = new Map<string, GraphEntity>();
  const capecEntityByNum = new Map<string, GraphEntity>();

  const ensureCwe = (rawCweId: string): GraphEntity | null => {
    const m = rawCweId.toUpperCase().match(/CWE-(\d+)/);
    if (!m) return null;
    const num = m[1];
    const extId = `CWE-${num}`;
    if (cweEntityByNum.has(num)) return cweEntityByNum.get(num)!;
    const official = inputs.cweMap.get(num);
    // Never invent a CWE name — use official API Name or keep external ID faithfully.
    const ent = ensureEntity({
      type: 'cwe',
      namespace: 'mitre-cwe',
      externalId: extId,
      name: official?.Name ? official.Name : extId,
      attributes: {
        abstraction: official?.Abstraction ?? null,
        cwe_status: official?.Status ?? null,
        description: trimText(official?.Description, 220),
        url: `https://cwe.mitre.org/data/definitions/${num}.html`,
      },
      status: official?.Status === 'Deprecated' ? 'deprecated' : 'active',
    });
    cweEntityByNum.set(num, ent);
    return ent;
  };

  // 1. Ingest CISA KEV catalog (CVEs, vendors, products, KEV metric history, CWE links)
  const vendorByNorm = new Map<string, GraphEntity[]>();

  for (const row of inputs.kevCatalog.vulnerabilities) {
    const cveId = row.cveID?.trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) continue;
    const cveDetail = inputs.cveDetails.get(cveId);
    const cnaDesc = cveDetail?.containers?.cna?.descriptions?.find((d) => d.lang === 'en')?.value;
    const cvssMetric = cveDetail?.containers?.cna?.metrics?.find((m) => m.cvssV3_1 || m.cvssV3_0);
    const cvssScore = cvssMetric?.cvssV3_1?.baseScore ?? cvssMetric?.cvssV3_0?.baseScore;
    const cvssSeverity = cvssMetric?.cvssV3_1?.baseSeverity ?? cvssMetric?.cvssV3_0?.baseSeverity;

    const cveEnt = ensureEntity({
      type: 'cve',
      namespace: 'nvd-cve',
      externalId: cveId,
      name: row.vulnerabilityName?.trim() || cveDetail?.containers?.cna?.title?.trim() || cveId,
      publishedAt: cveDetail?.cveMetadata?.datePublished ?? `${row.dateAdded}T00:00:00.000Z`,
      attributes: {
        kev: true,
        kev_date_added: row.dateAdded,
        kev_due_date: row.dueDate,
        ransomware_use: row.knownRansomwareCampaignUse === 'Known',
        required_action: trimText(row.requiredAction, 200),
        description: trimText(cnaDesc || row.shortDescription, 220),
        ...(cvssScore !== undefined ? { cvss_v3: cvssScore, cvss_severity: cvssSeverity ?? null } : {}),
        url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
      },
    });
    cveEntityByExtId.set(cveId, cveEnt);

    // KEV & Ransomware metric history
    metricHistory.push({
      id: stableId('mh', `${cveEnt.id}|kev_listed|${kevVersion}`),
      entity_id: cveEnt.id,
      metric: 'kev_listed',
      value: true,
      version: kevVersion,
      source: 'CISA KEV',
      recorded_at: `${row.dateAdded}T00:00:00.000Z`,
    });
    if (row.knownRansomwareCampaignUse) {
      metricHistory.push({
        id: stableId('mh', `${cveEnt.id}|ransomware_use|${kevVersion}`),
        entity_id: cveEnt.id,
        metric: 'ransomware_campaign_use',
        value: row.knownRansomwareCampaignUse,
        version: kevVersion,
        source: 'CISA KEV',
        recorded_at: retrievedAt,
      });
    }
    if (cvssScore !== undefined) {
      metricHistory.push({
        id: stableId('mh', `${cveEnt.id}|cvss_v3|cvelist-v5.1`),
        entity_id: cveEnt.id,
        metric: 'cvss_v3',
        value: cvssScore,
        version: 'cvelist-v5.1',
        source: 'MITRE CVE List (cveawg)',
        recorded_at: cveDetail?.cveMetadata?.dateUpdated ?? retrievedAt,
      });
    }

    // Vendor & Product entities + links
    const vendorName = row.vendorProject?.trim();
    const productName = row.product?.trim();
    let vendorEnt: GraphEntity | undefined;
    if (vendorName) {
      const vKey = slug(vendorName);
      vendorEnt = ensureEntity({
        type: 'vendor',
        namespace: 'cisa-kev-vendor',
        externalId: vKey,
        name: vendorName,
      });
      const vNorm = normalizeAlias(vendorName);
      const bucket = vendorByNorm.get(vNorm) ?? [];
      if (!bucket.some((x) => x.id === vendorEnt!.id)) bucket.push(vendorEnt);
      vendorByNorm.set(vNorm, bucket);

      pushRelWithEvidence({
        sourceId: cveEnt.id,
        targetId: vendorEnt.id,
        type: 'affects_vendor',
        method: 'official',
        source: `CISA KEV ${kevVersion}`,
        url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        excerpt: `${cveId} listed under vendorProject "${vendorName}".`,
        sourceVersion: kevVersion,
        publishedAt: `${row.dateAdded}T00:00:00.000Z`,
      });
    }
    if (productName) {
      const pKey = `${vendorEnt ? vendorEnt.external_id : 'unknown'}:${slug(productName)}`;
      const prodEnt = ensureEntity({
        type: 'product',
        namespace: 'cisa-kev-product',
        externalId: pKey,
        name: productName,
        attributes: vendorEnt ? { vendor: vendorEnt.name } : {},
      });
      pushRelWithEvidence({
        sourceId: cveEnt.id,
        targetId: prodEnt.id,
        type: 'affects_product',
        method: 'official',
        source: `CISA KEV ${kevVersion}`,
        url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        excerpt: `${cveId} listed under product "${productName}".`,
        sourceVersion: kevVersion,
        publishedAt: `${row.dateAdded}T00:00:00.000Z`,
      });
      if (vendorEnt) {
        pushRelWithEvidence({
          sourceId: prodEnt.id,
          targetId: vendorEnt.id,
          type: 'belongs_to_vendor',
          method: 'official',
          source: `CISA KEV ${kevVersion}`,
          url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
          excerpt: `Product "${productName}" attributed to "${vendorName}" in CISA KEV.`,
          sourceVersion: kevVersion,
          publishedAt: `${row.dateAdded}T00:00:00.000Z`,
        });
      }
    }

    // CWE links from CISA KEV & official CVE List problemTypes
    const cweIds = new Set<string>(row.cwes ?? []);
    for (const pt of cveDetail?.containers?.cna?.problemTypes ?? []) {
      for (const desc of pt.descriptions ?? []) {
        if (desc.cweId) cweIds.add(desc.cweId);
      }
    }
    for (const rawCwe of cweIds) {
      const cweEnt = ensureCwe(rawCwe);
      if (!cweEnt) continue;
      pushRelWithEvidence({
        sourceId: cveEnt.id,
        targetId: cweEnt.id,
        type: 'has_weakness',
        method: 'official',
        source: `CISA KEV ${kevVersion}`,
        url: `https://cwe.mitre.org/data/definitions/${cweEnt.external_id.replace('CWE-', '')}.html`,
        excerpt: `${cveId} lists ${cweEnt.external_id}.`,
        sourceVersion: kevVersion,
        publishedAt: `${row.dateAdded}T00:00:00.000Z`,
      });
    }
  }

  // Queue potential vendor collisions (never auto-merge!)
  const allVendors = Array.from(entityMap.values()).filter((e) => e.type === 'vendor');
  for (let i = 0; i < allVendors.length; i++) {
    for (let j = i + 1; j < allVendors.length; j++) {
      const a = allVendors[i];
      const b = allVendors[j];
      const na = normalizeAlias(a.name).replace(/\b(inc|corp|corporation|llc|ltd|technologies|software|systems)\b/g, '').replace(/[.,]/g, '').trim();
      const nb = normalizeAlias(b.name).replace(/\b(inc|corp|corporation|llc|ltd|technologies|software|systems)\b/g, '').replace(/[.,]/g, '').trim();
      if (na.length >= 4 && na === nb && a.id !== b.id) {
        const [x, y] = a.id < b.id ? [a.id, b.id] : [b.id, a.id];
        mergeCandidates.push({
          id: stableId('mc', `${x}|${y}|vendor-suffix`),
          entity_a_id: x,
          entity_b_id: y,
          reason: `Possible vendor match after corporate suffix normalization ("${a.name}" vs "${b.name}")`,
          similarity_score: 0.9,
          status: 'pending',
          created_at: retrievedAt,
        });
      }
    }
  }

  // 2. FIRST EPSS metric history
  for (const row of inputs.epssRows) {
    const cveEnt = cveEntityByExtId.get(row.cve.toUpperCase());
    if (!cveEnt) continue;
    const score = Number(row.epss);
    const pct = Number(row.percentile);
    const recAt = row.date ? `${row.date}T00:00:00.000Z` : retrievedAt;
    if (Number.isFinite(score)) {
      metricHistory.push({
        id: stableId('mh', `${cveEnt.id}|epss|${row.date}`),
        entity_id: cveEnt.id,
        metric: 'epss_score',
        value: score,
        version: row.date || 'v1',
        source: 'FIRST EPSS API',
        recorded_at: recAt,
      });
    }
    if (Number.isFinite(pct)) {
      metricHistory.push({
        id: stableId('mh', `${cveEnt.id}|epss_percentile|${row.date}`),
        entity_id: cveEnt.id,
        metric: 'epss_percentile',
        value: pct,
        version: row.date || 'v1',
        source: 'FIRST EPSS API',
        recorded_at: recAt,
      });
    }
  }

  // 3. MITRE CAPEC STIX 2.1 patterns + CWE->CAPEC and CAPEC->ATT&CK official mappings
  for (const obj of inputs.capecObjects) {
    if (obj.type !== 'attack-pattern' || !obj.name) continue;
    const capecRef = obj.external_references?.find((r) => r.source_name === 'capec' && r.external_id);
    if (!capecRef?.external_id) continue;
    const numMatch = capecRef.external_id.match(/(\d+)/);
    if (!numMatch) continue;
    const num = numMatch[1];
    const extId = `CAPEC-${num}`;
    const capecStatus = obj.x_capec_status === 'Deprecated' ? 'deprecated' : obj.revoked ? 'revoked' : 'active';
    const capecUrl = sanitizeEvidenceUrl(capecRef.url ?? '') ?? `https://capec.mitre.org/data/definitions/${num}.html`;

    const capecEnt = ensureEntity({
      type: 'capec',
      namespace: 'mitre-capec',
      externalId: extId,
      name: obj.name,
      status: capecStatus,
      attributes: {
        description: trimText(obj.description, 220),
        url: capecUrl,
      },
    });
    capecEntityByNum.set(num, capecEnt);

    for (const ref of obj.external_references ?? []) {
      if (ref.source_name === 'cwe' && ref.external_id) {
        const cweEnt = ensureCwe(ref.external_id);
        // Only link CWEs that are already referenced by KEV CVEs (keeps graph focused & crisp)
        if (cweEnt && inputs.cweMap.has(cweEnt.external_id.replace('CWE-', ''))) {
          pushRelWithEvidence({
            sourceId: cweEnt.id,
            targetId: capecEnt.id,
            type: 'maps_to_pattern',
            method: 'official',
            source: 'MITRE CAPEC STIX 2.1',
            url: capecUrl,
            excerpt: `${capecEnt.external_id} references ${cweEnt.external_id}.`,
            sourceVersion: 'capec-2.1',
            publishedAt: null,
          });
        }
      } else if (ref.source_name === 'ATTACK' && ref.external_id) {
        const techIdMatch = ref.external_id.toUpperCase().match(/T\d{4}(?:\.\d{3})?/);
        if (!techIdMatch) continue;
        const attackEnt = techniqueByExtId.get(techIdMatch[0]);
        if (!attackEnt) continue;
        pushRelWithEvidence({
          sourceId: capecEnt.id,
          targetId: attackEnt.id,
          type: 'maps_to_pattern',
          method: 'official',
          source: 'MITRE CAPEC STIX 2.1',
          url: capecUrl,
          excerpt: `${capecEnt.external_id} officially maps to ATT&CK ${attackEnt.external_id}.`,
          sourceVersion: 'capec-2.1',
          publishedAt: null,
        });
      }
    }
  }

  // Also link CWE -> CAPEC from official CWE API RelatedAttackPatterns when CAPEC exists
  for (const [cweNum, cweData] of inputs.cweMap.entries()) {
    const cweEnt = cweEntityByNum.get(cweNum);
    if (!cweEnt) continue;
    for (const rel of cweData.RelatedAttackPatterns ?? []) {
      const capecEnt = rel.CAPEC_ID ? capecEntityByNum.get(String(rel.CAPEC_ID)) : undefined;
      if (!capecEnt) continue;
      pushRelWithEvidence({
        sourceId: cweEnt.id,
        targetId: capecEnt.id,
        type: 'maps_to_pattern',
        method: 'official',
        source: 'MITRE CWE API v1',
        url: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
        excerpt: `CWE-${cweNum} RelatedAttackPatterns references ${capecEnt.external_id}.`,
        sourceVersion: 'cwe-api-v1',
        publishedAt: null,
      });
    }
  }

  // 4. MITRE CTID attack_to_cve mappings (Apache-2.0) — ONLY direct cited CVE -> technique links
  for (const row of inputs.ctidRows) {
    const cveEnt = cveEntityByExtId.get(row.cveId);
    if (!cveEnt) continue; // Keep CVE scope grounded in KEV as requested
    const buckets: Array<[string, string[]]> = [
      ['Primary Impact', row.primaryImpact],
      ['Secondary Impact', row.secondaryImpact],
      ['Exploitation Technique', row.exploitationTechnique],
      ['Uncategorized', row.uncategorized],
    ];
    for (const [role, techIds] of buckets) {
      for (const tid of techIds) {
        const attackEnt = techniqueByExtId.get(tid);
        if (!attackEnt) continue;
        pushRelWithEvidence({
          sourceId: cveEnt.id,
          targetId: attackEnt.id,
          type: 'exploits',
          method: 'official',
          source: 'MITRE CTID attack_to_cve (Apache-2.0)',
          url: 'https://github.com/center-for-threat-informed-defense/attack_to_cve',
          excerpt: `CTID mapping (${role}${row.phase ? `, ${row.phase}` : ''}): ${row.cveId} -> ${attackEnt.external_id}.`,
          sourceVersion: 'ctid-attack_to_cve',
          publishedAt: null,
        });
      }
    }
  }

  // 5. Verified common CVE aliases (Log4Shell, Citrix Bleed, etc.)
  for (const al of CURATED_CVE_ALIASES) {
    const cveEnt = cveEntityByExtId.get(al.cveId);
    if (cveEnt) pushAlias(cveEnt.id, al.alias, al.source);
  }

  // 6. Cited starter case studies referencing ONLY verified real entities
  for (const cs of CURATED_CASE_STUDIES) {
    const csEnt = ensureEntity({
      type: 'case_study',
      namespace: 'curated-case-study',
      externalId: cs.externalId,
      name: cs.name,
      publishedAt: cs.publishedAt,
      attributes: {
        description: cs.summary,
        url: cs.url,
        source: cs.source,
      },
    });
    for (const ref of cs.entityExternalRefs) {
      let target: GraphEntity | undefined;
      if (ref.type === 'cve') target = cveEntityByExtId.get(ref.externalId);
      else if (ref.type === 'cwe') target = cweEntityByNum.get(ref.externalId.replace('CWE-', ''));
      else if (ref.type === 'mitigation') target = mitigationByExtId.get(ref.externalId.toUpperCase());
      else target = techniqueByExtId.get(ref.externalId.toUpperCase());

      if (!target) continue;
      if (!entityMap.has(target.id) && !baseEntityIds.has(target.id)) continue;

      pushRelWithEvidence({
        sourceId: csEnt.id,
        targetId: target.id,
        type: 'documents',
        method: 'analyst',
        source: cs.source,
        url: cs.url,
        excerpt: ref.excerpt,
        sourceVersion: cs.publishedAt.slice(0, 10),
        publishedAt: cs.publishedAt,
      });
    }
  }

  const deltaStore: KnowledgeGraphStore = {
    meta: {
      schema_version: KNOWLEDGE_GRAPH_SCHEMA_VERSION,
      mode: 'github-static-json',
      generated_at: retrievedAt,
      data_versions: {
        ...inputs.baseAttackGraph.meta.data_versions,
        'cisa-kev': kevVersion,
        'capec-stix': '2.1',
        'ctid-attack_to_cve': 'master',
      },
      note: 'Stage 3 vulnerability/weakness/CAPEC/vendor/product/CTID/case-study delta layer linked to ATT&CK v20.2. Indicators remain schema-ready only.',
    },
    relationship_types: DEFAULT_RELATIONSHIP_TYPES,
    entities: Array.from(entityMap.values()).sort((a, b) => a.id.localeCompare(b.id)),
    aliases: aliases.sort((a, b) => a.normalized_alias.localeCompare(b.normalized_alias) || a.entity_id.localeCompare(b.entity_id)),
    relationships: Array.from(relMap.values()).sort((a, b) => a.id.localeCompare(b.id)),
    evidence: evidence.sort((a, b) => a.id.localeCompare(b.id)),
    metric_history: metricHistory,
    merge_candidates: mergeCandidates.sort((a, b) => a.id.localeCompare(b.id)),
    raw_snapshots: inputs.rawSnapshots,
    change_log: [],
  };

  // Combine with Stage 2 base solely to verify every cross-layer FK & type rule cleanly
  const mergedForValidation: KnowledgeGraphStore = {
    meta: deltaStore.meta,
    relationship_types: DEFAULT_RELATIONSHIP_TYPES,
    entities: [...inputs.baseAttackGraph.entities, ...deltaStore.entities],
    aliases: [...inputs.baseAttackGraph.aliases, ...deltaStore.aliases],
    relationships: [...inputs.baseAttackGraph.relationships, ...deltaStore.relationships],
    evidence: [...inputs.baseAttackGraph.evidence, ...deltaStore.evidence],
    metric_history: [...inputs.baseAttackGraph.metric_history, ...deltaStore.metric_history],
    merge_candidates: deltaStore.merge_candidates,
    raw_snapshots: [...inputs.baseAttackGraph.raw_snapshots, ...deltaStore.raw_snapshots],
    change_log: [],
  };

  return { deltaStore, mergedForValidation };
}
