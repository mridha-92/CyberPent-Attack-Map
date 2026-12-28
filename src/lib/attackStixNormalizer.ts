import type {
  AttackGroup,
  AttackMapDataset,
  AttackMitigation,
  AttackSoftware,
  AttackTactic,
  AttackTechnique,
  LinkedVulnerability,
  MapDomain,
  SharedTacticLink,
} from '../types/attackMap.ts';

export interface StixExternalRef {
  source_name?: string;
  external_id?: string;
  url?: string;
}

export interface StixObject {
  id: string;
  type: string;
  name?: string;
  description?: string;
  aliases?: string[];
  revoked?: boolean;
  deprecated?: boolean;
  x_mitre_deprecated?: boolean;
  x_mitre_version?: string;
  external_references?: StixExternalRef[];
  kill_chain_phases?: Array<{ kill_chain_name?: string; phase_name?: string }>;
  x_mitre_shortname?: string;
  x_mitre_platforms?: string[];
  x_mitre_data_sources?: string[];
  x_mitre_domains?: string[];
  x_mitre_is_subtechnique?: boolean;
  tactic_refs?: string[];
  source_ref?: string;
  target_ref?: string;
  relationship_type?: string;
  modified?: string;
  created?: string;
}

export interface StixBundle {
  type: string;
  id?: string;
  objects?: StixObject[];
}

export interface StixIndexVersion {
  version: string;
  modified?: string;
  url: string;
}

export interface StixIndexCollection {
  id?: string;
  name: string;
  versions: StixIndexVersion[];
}

export interface StixIndexJson {
  collections: StixIndexCollection[];
}

export const ATTACK_OFFICIAL_SITE_URL = 'https://attack.mitre.org/';

export const ATTACK_STIX_INDEX_URL =
  'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json';

export const DOMAIN_STIX_URLS: Record<MapDomain, string> = {
  enterprise:
    'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
  mobile:
    'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json',
  ics: 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json',
};

export function resolveDomainUrlsFromIndex(
  index: StixIndexJson | null | undefined
): Record<MapDomain, { url: string; version?: string; modified?: string }> {
  const out: Record<MapDomain, { url: string; version?: string; modified?: string }> = {
    enterprise: { url: DOMAIN_STIX_URLS.enterprise },
    mobile: { url: DOMAIN_STIX_URLS.mobile },
    ics: { url: DOMAIN_STIX_URLS.ics },
  };
  if (!index || !Array.isArray(index.collections)) return out;

  for (const col of index.collections) {
    if (!col || !Array.isArray(col.versions) || col.versions.length === 0) continue;
    const latest = col.versions[0];
    if (!latest?.url) continue;
    const nameLower = (col.name ?? '').toLowerCase();
    let domain: MapDomain | null = null;
    if (nameLower.includes('enterprise')) domain = 'enterprise';
    else if (nameLower.includes('mobile')) domain = 'mobile';
    else if (nameLower.includes('ics')) domain = 'ics';
    if (domain) {
      out[domain] = {
        url: latest.url,
        version: latest.version ? `v${latest.version.replace(/^v/i, '')}` : undefined,
        modified: latest.modified,
      };
    }
  }
  return out;
}

export function extractAttackOrgVersion(html: string): string | undefined {
  const match =
    html.match(/ATT&amp;CK\s+(?:content\s+)?v(\d+(?:\.\d+)*)/i) ||
    html.match(/ATT&CK\s+(?:content\s+)?v(\d+(?:\.\d+)*)/i) ||
    html.match(/versions\/v(\d+(?:\.\d+)*)/i);
  return match?.[1] ? `v${match[1]}` : undefined;
}

const KILL_CHAIN_BY_DOMAIN: Record<MapDomain, string> = {
  enterprise: 'mitre-attack',
  mobile: 'mitre-mobile-attack',
  ics: 'mitre-ics-attack',
};

const DOMAIN_SOURCE_NAME: Record<MapDomain, string> = {
  enterprise: 'mitre-attack',
  mobile: 'mitre-mobile-attack',
  ics: 'mitre-ics-attack',
};

export function isActiveStixObject(obj: StixObject | null | undefined): obj is StixObject {
  if (!obj || typeof obj !== 'object') return false;
  if (obj.revoked === true) return false;
  if (obj.x_mitre_deprecated === true) return false;
  if (obj.deprecated === true) return false;
  return true;
}

function safeMitreUrl(rawUrl: string | undefined, fallbackId: string, kindPath: string): string {
  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.toString();
      }
    } catch {
      // Fallback below
    }
  }
  return `https://attack.mitre.org/${kindPath}/${encodeURIComponent(fallbackId)}/`;
}

function findMitreExternalRef(
  obj: StixObject,
  preferredDomain?: MapDomain
): { id: string; url: string } | null {
  const refs = obj.external_references ?? [];
  const preferred = preferredDomain ? DOMAIN_SOURCE_NAME[preferredDomain] : undefined;
  const hit =
    (preferred ? refs.find((r) => r.source_name === preferred && r.external_id) : undefined) ??
    refs.find(
      (r) =>
        (r.source_name === 'mitre-attack' ||
          r.source_name === 'mitre-mobile-attack' ||
          r.source_name === 'mitre-ics-attack') &&
        r.external_id
    );
  if (!hit?.external_id) return null;
  const pathMap: Record<string, string> = {
    'x-mitre-tactic': 'tactics',
    'attack-pattern': 'techniques',
    'intrusion-set': 'groups',
    malware: 'software',
    tool: 'software',
    'course-of-action': 'mitigations',
  };
  return {
    id: hit.external_id,
    url: safeMitreUrl(hit.url, hit.external_id, pathMap[obj.type] ?? 'techniques'),
  };
}

function shortenTacticName(name: string): string {
  const map: Record<string, string> = {
    'Initial Access': 'Init Access',
    'Defense Evasion': 'Def Evasion',
    'Defense Impairment': 'Def Impair',
    'Privilege Escalation': 'Priv Esc',
    'Credential Access': 'Cred Access',
    'Lateral Movement': 'Lat Move',
    'Command and Control': 'C2',
    'Resource Development': 'Resource Dev',
    'Impair Process Control': 'Impair Ctrl',
    'Inhibit Response Function': 'Inhibit Resp',
    'Network Effects': 'Net Effects',
    'Remote Service Effects': 'Remote Eff',
    'Persistence': 'Persistence',
    'Reconnaissance': 'Recon',
  };
  if (map[name]) return map[name];
  return name.length > 13 ? name.slice(0, 12).trim() : name;
}

function trimSentence(text: string | undefined, maxLen: number): string {
  if (!text) return '';
  const cleaned = text.replace(/\s+/g, ' ').replace(/\(Citation:[^)]*\)/g, '').trim();
  if (cleaned.length <= maxLen) return cleaned;
  const cut = cleaned.slice(0, maxLen);
  const lastPeriod = cut.lastIndexOf('. ');
  if (lastPeriod > maxLen * 0.45) return cut.slice(0, lastPeriod + 1);
  const lastSpace = cut.lastIndexOf(' ');
  return `${cut.slice(0, lastSpace > 0 ? lastSpace : maxLen).trim()}…`;
}

export interface NormalizedDomainPayload {
  domain: MapDomain;
  version: string;
  releaseDate?: string;
  tactics: AttackTactic[];
  techniques: AttackTechnique[];
  sharedTacticLinks: SharedTacticLink[];
  groups: AttackGroup[];
  software: AttackSoftware[];
  mitigations: AttackMitigation[];
}

/**
 * Normalizes a single official MITRE ATT&CK STIX 2.1 domain bundle.
 * Derives tactics, exact order (via x-mitre-matrix.tactic_refs), techniques,
 * sub-technique counts, and cross-tactic shared links dynamically without hardcoding.
 */
export function normalizeDomainStixBundle(
  bundle: StixBundle,
  domain: MapDomain,
  fallbackVersion?: string,
  options?: { maxDescription?: number; maxGroups?: number; maxSoftware?: number; maxMitigations?: number }
): NormalizedDomainPayload {
  if (!bundle || bundle.type !== 'bundle' || !Array.isArray(bundle.objects)) {
    throw new Error(`Invalid STIX 2.1 bundle structure for ${domain}.`);
  }

  const maxDesc = options?.maxDescription ?? 280;
  const objects = bundle.objects.filter(isActiveStixObject);

  // Extract official release version and modified date from x-mitre-collection
  const collection = objects.find((o) => o.type === 'x-mitre-collection');
  const version = collection?.x_mitre_version
    ? `v${collection.x_mitre_version.replace(/^v/i, '')}`
    : fallbackVersion ?? 'STIX 2.1';
  const releaseDate = collection?.modified ?? collection?.created;

  // Map tactics by STIX ID and shortname
  const tacticStixMap = new Map<string, StixObject>();
  const allDomainTactics: StixObject[] = [];
  for (const obj of objects) {
    if (obj.type === 'x-mitre-tactic') {
      tacticStixMap.set(obj.id, obj);
      allDomainTactics.push(obj);
    }
  }

  // Derive authoritative tactic order from x-mitre-matrix.tactic_refs
  const orderedTacticStixIds: string[] = [];
  const matrices = objects.filter((o) => o.type === 'x-mitre-matrix' && Array.isArray(o.tactic_refs));
  // Prefer matrix whose name matches domain; otherwise use largest matrix
  matrices.sort((a, b) => (b.tactic_refs?.length ?? 0) - (a.tactic_refs?.length ?? 0));
  for (const m of matrices) {
    for (const tid of m.tactic_refs ?? []) {
      if (tacticStixMap.has(tid) && !orderedTacticStixIds.includes(tid)) {
        orderedTacticStixIds.push(tid);
      }
    }
  }
  // Include any remaining active tactic not referenced in matrix
  for (const tacObj of allDomainTactics) {
    if (!orderedTacticStixIds.includes(tacObj.id)) {
      orderedTacticStixIds.push(tacObj.id);
    }
  }

  const shortnameToTacticId = new Map<string, string>();
  const tactics: AttackTactic[] = [];
  orderedTacticStixIds.forEach((stixId, idx) => {
    const obj = tacticStixMap.get(stixId);
    if (!obj || !obj.name) return;
    const ref = findMitreExternalRef(obj, domain);
    if (!ref) return;
    if (obj.x_mitre_shortname) {
      shortnameToTacticId.set(obj.x_mitre_shortname, ref.id);
    }
    tactics.push({
      id: ref.id,
      name: obj.name,
      shortName: shortenTacticName(obj.name),
      domain,
      order: idx + 1,
      description: trimSentence(obj.description, maxDesc),
      url: ref.url,
      techniqueCount: 0,
      parentTechniqueCount: 0,
      subTechniqueCount: 0,
      totalCatalogCount: 0,
    });
  });

  const killChainName = KILL_CHAIN_BY_DOMAIN[domain];
  const stixIdToEntity = new Map<string, { kind: 'technique' | 'group' | 'software' | 'mitigation'; id: string }>();
  const techniques: AttackTechnique[] = [];
  const groups: AttackGroup[] = [];
  const software: AttackSoftware[] = [];
  const mitigations: AttackMitigation[] = [];

  for (const obj of objects) {
    const ref = findMitreExternalRef(obj, domain);
    if (!ref || !obj.name) continue;

    if (obj.type === 'attack-pattern') {
      const tacticIds: string[] = [];
      for (const phase of obj.kill_chain_phases ?? []) {
        if (!phase.phase_name) continue;
        if (phase.kill_chain_name && phase.kill_chain_name !== killChainName) continue;
        const tacId = shortnameToTacticId.get(phase.phase_name);
        if (tacId && !tacticIds.includes(tacId)) tacticIds.push(tacId);
      }
      if (tacticIds.length === 0) continue;

      const isSub = obj.x_mitre_is_subtechnique === true || ref.id.includes('.');
      const parentId = isSub && ref.id.includes('.') ? ref.id.split('.')[0] : undefined;

      techniques.push({
        id: ref.id,
        name: obj.name,
        parentId,
        subTechniqueCount: 0,
        domains: [domain],
        tacticIds,
        description: trimSentence(obj.description, maxDesc),
        platforms: (obj.x_mitre_platforms ?? []).slice(0, 6),
        dataSources: (obj.x_mitre_data_sources ?? []).slice(0, 6),
        mitigationIds: [],
        url: ref.url,
      });
      stixIdToEntity.set(obj.id, { kind: 'technique', id: ref.id });
    } else if (obj.type === 'intrusion-set') {
      groups.push({
        id: ref.id,
        name: obj.name,
        aliases: (obj.aliases ?? []).filter((a) => a !== obj.name).slice(0, 6),
        domains: [domain],
        description: trimSentence(obj.description, maxDesc),
        techniqueIds: [],
        softwareIds: [],
        url: ref.url,
      });
      stixIdToEntity.set(obj.id, { kind: 'group', id: ref.id });
    } else if (obj.type === 'malware' || obj.type === 'tool') {
      software.push({
        id: ref.id,
        name: obj.name,
        kind: obj.type === 'malware' ? 'malware' : 'tool',
        domains: [domain],
        description: trimSentence(obj.description, maxDesc),
        platforms: (obj.x_mitre_platforms ?? []).slice(0, 5),
        techniqueIds: [],
        groupIds: [],
        url: ref.url,
      });
      stixIdToEntity.set(obj.id, { kind: 'software', id: ref.id });
    } else if (obj.type === 'course-of-action') {
      mitigations.push({
        id: ref.id,
        name: obj.name,
        domains: [domain],
        description: trimSentence(obj.description, maxDesc),
        techniqueIds: [],
        url: ref.url,
      });
      stixIdToEntity.set(obj.id, { kind: 'mitigation', id: ref.id });
    }
  }

  const techById = new Map(techniques.map((t) => [t.id, t]));
  const groupById = new Map(groups.map((g) => [g.id, g]));
  const swById = new Map(software.map((s) => [s.id, s]));
  const mitById = new Map(mitigations.map((m) => [m.id, m]));

  // Wire relationships (mitigates / uses)
  for (const obj of objects) {
    if (obj.type !== 'relationship' || !obj.source_ref || !obj.target_ref) continue;
    const src = stixIdToEntity.get(obj.source_ref);
    const tgt = stixIdToEntity.get(obj.target_ref);
    if (!src || !tgt) continue;

    if (obj.relationship_type === 'mitigates' && src.kind === 'mitigation' && tgt.kind === 'technique') {
      const m = mitById.get(src.id);
      const t = techById.get(tgt.id);
      if (m && t) {
        if (!m.techniqueIds.includes(t.id)) m.techniqueIds.push(t.id);
        if (!t.mitigationIds.includes(m.id)) t.mitigationIds.push(m.id);
      }
    } else if (obj.relationship_type === 'uses' && src.kind === 'group' && tgt.kind === 'technique') {
      const g = groupById.get(src.id);
      if (g && !g.techniqueIds.includes(tgt.id)) g.techniqueIds.push(tgt.id);
    } else if (obj.relationship_type === 'uses' && src.kind === 'group' && tgt.kind === 'software') {
      const g = groupById.get(src.id);
      const s = swById.get(tgt.id);
      if (g && s) {
        if (!g.softwareIds.includes(s.id)) g.softwareIds.push(s.id);
        if (!s.groupIds.includes(g.id)) s.groupIds.push(g.id);
      }
    } else if (obj.relationship_type === 'uses' && src.kind === 'software' && tgt.kind === 'technique') {
      const s = swById.get(src.id);
      if (s && !s.techniqueIds.includes(tgt.id)) s.techniqueIds.push(tgt.id);
    }
  }

  // Compute subTechniqueCount per parent technique
  const subCountByParent = new Map<string, number>();
  for (const t of techniques) {
    if (t.parentId) {
      subCountByParent.set(t.parentId, (subCountByParent.get(t.parentId) ?? 0) + 1);
    }
  }
  for (const t of techniques) {
    if (!t.parentId) {
      t.subTechniqueCount = subCountByParent.get(t.id) ?? 0;
    }
  }

  // Compute exact tactic technique / parent / sub-technique counts
  const tacticById = new Map(tactics.map((t) => [t.id, t]));
  const tacticOrder = new Map(tactics.map((t) => [t.id, t.order]));
  const pairSharedTechs = new Map<string, Set<string>>();

  for (const t of techniques) {
    for (const tacId of t.tacticIds) {
      const tac = tacticById.get(tacId);
      if (!tac) continue;
      if (t.parentId) {
        tac.subTechniqueCount += 1;
      } else {
        tac.parentTechniqueCount += 1;
      }
    }

    // Shared parent techniques across multiple tactics create bundled inter-tactic links
    if (t.tacticIds.length > 1) {
      const sortedTacIds = [...new Set(t.tacticIds)].sort(
        (a, b) => (tacticOrder.get(a) ?? 999) - (tacticOrder.get(b) ?? 999)
      );
      for (let i = 0; i < sortedTacIds.length; i++) {
        for (let j = i + 1; j < sortedTacIds.length; j++) {
          const k = `${sortedTacIds[i]}|${sortedTacIds[j]}`;
          let set = pairSharedTechs.get(k);
          if (!set) {
            set = new Set<string>();
            pairSharedTechs.set(k, set);
          }
          // Prefer counting parent techniques cleanly; include sub-techniques for visibility
          set.add(t.parentId ?? t.id);
        }
      }
    }
  }

  for (const tac of tactics) {
    tac.techniqueCount = tac.parentTechniqueCount;
    tac.totalCatalogCount = tac.parentTechniqueCount;
  }

  const sharedTacticLinks: SharedTacticLink[] = [];
  for (const [key, techSet] of pairSharedTechs.entries()) {
    const [sourceTacticId, targetTacticId] = key.split('|');
    const sharedTechniqueIds = Array.from(techSet).sort();
    sharedTacticLinks.push({
      id: `${domain}:${sourceTacticId}:${targetTacticId}`,
      domain,
      sourceTacticId,
      targetTacticId,
      sharedTechniqueIds,
      weight: sharedTechniqueIds.length,
    });
  }
  sharedTacticLinks.sort((a, b) => b.weight - a.weight || a.id.localeCompare(b.id));

  // Keep lists compact & ordered by relevance (technique coverage)
  const sortGroups = [...groups].sort(
    (a, b) => b.techniqueIds.length - a.techniqueIds.length || a.id.localeCompare(b.id)
  );
  const sortSw = [...software].sort(
    (a, b) => b.techniqueIds.length - a.techniqueIds.length || a.id.localeCompare(b.id)
  );
  const sortMits = [...mitigations].sort(
    (a, b) => b.techniqueIds.length - a.techniqueIds.length || a.id.localeCompare(b.id)
  );

  return {
    domain,
    version,
    releaseDate,
    tactics,
    techniques,
    sharedTacticLinks,
    groups: options?.maxGroups ? sortGroups.slice(0, options.maxGroups) : sortGroups,
    software: options?.maxSoftware ? sortSw.slice(0, options.maxSoftware) : sortSw,
    mitigations: options?.maxMitigations ? sortMits.slice(0, options.maxMitigations) : sortMits,
  };
}

/**
 * Merges normalized Enterprise, Mobile, and ICS domain payloads into a single compact AttackMapDataset.
 */
export function mergeDomainPayloads(
  domains: NormalizedDomainPayload[],
  vulnerabilities: LinkedVulnerability[],
  metaOverrides?: Partial<AttackMapDataset['meta']>
): AttackMapDataset {
  const tactics: AttackTactic[] = [];
  const sharedTacticLinks: SharedTacticLink[] = [];
  const techMap = new Map<string, AttackTechnique>();
  const groupMap = new Map<string, AttackGroup>();
  const swMap = new Map<string, AttackSoftware>();
  const mitMap = new Map<string, AttackMitigation>();

  for (const dom of domains) {
    tactics.push(...dom.tactics);
    sharedTacticLinks.push(...dom.sharedTacticLinks);

    for (const t of dom.techniques) {
      const existing = techMap.get(t.id);
      if (!existing) {
        techMap.set(t.id, { ...t, domains: [...t.domains], tacticIds: [...t.tacticIds], mitigationIds: [...t.mitigationIds] });
      } else {
        if (!existing.domains.includes(dom.domain)) existing.domains.push(dom.domain);
        for (const tid of t.tacticIds) if (!existing.tacticIds.includes(tid)) existing.tacticIds.push(tid);
        for (const mid of t.mitigationIds) if (!existing.mitigationIds.includes(mid)) existing.mitigationIds.push(mid);
        existing.subTechniqueCount = Math.max(existing.subTechniqueCount, t.subTechniqueCount);
      }
    }

    for (const g of dom.groups) {
      const existing = groupMap.get(g.id);
      if (!existing) {
        groupMap.set(g.id, { ...g, domains: [...g.domains], techniqueIds: [...g.techniqueIds], softwareIds: [...g.softwareIds] });
      } else {
        if (!existing.domains.includes(dom.domain)) existing.domains.push(dom.domain);
        for (const tid of g.techniqueIds) if (!existing.techniqueIds.includes(tid)) existing.techniqueIds.push(tid);
        for (const sid of g.softwareIds) if (!existing.softwareIds.includes(sid)) existing.softwareIds.push(sid);
      }
    }

    for (const s of dom.software) {
      const existing = swMap.get(s.id);
      if (!existing) {
        swMap.set(s.id, { ...s, domains: [...s.domains], techniqueIds: [...s.techniqueIds], groupIds: [...s.groupIds] });
      } else {
        if (!existing.domains.includes(dom.domain)) existing.domains.push(dom.domain);
        for (const tid of s.techniqueIds) if (!existing.techniqueIds.includes(tid)) existing.techniqueIds.push(tid);
        for (const gid of s.groupIds) if (!existing.groupIds.includes(gid)) existing.groupIds.push(gid);
      }
    }

    for (const m of dom.mitigations) {
      const existing = mitMap.get(m.id);
      if (!existing) {
        mitMap.set(m.id, { ...m, domains: [...m.domains], techniqueIds: [...m.techniqueIds] });
      } else {
        if (!existing.domains.includes(dom.domain)) existing.domains.push(dom.domain);
        for (const tid of m.techniqueIds) if (!existing.techniqueIds.includes(tid)) existing.techniqueIds.push(tid);
      }
    }
  }

  const ent = domains.find((d) => d.domain === 'enterprise') ?? domains[0];
  const version = ent?.version ?? 'STIX 2.1';
  const releaseDate = ent?.releaseDate;

  const techniques = Array.from(techMap.values()).sort((a, b) => a.id.localeCompare(b.id));
  const groups = Array.from(groupMap.values()).sort(
    (a, b) => b.techniqueIds.length - a.techniqueIds.length || a.id.localeCompare(b.id)
  );
  const software = Array.from(swMap.values()).sort(
    (a, b) => b.techniqueIds.length - a.techniqueIds.length || a.id.localeCompare(b.id)
  );
  const mitigations = Array.from(mitMap.values()).sort(
    (a, b) => b.techniqueIds.length - a.techniqueIds.length || a.id.localeCompare(b.id)
  );

  const parentCount = techniques.filter((t) => !t.parentId).length;
  const subCount = techniques.filter((t) => Boolean(t.parentId)).length;

  return {
    meta: {
      title: `MITRE ATT&CK ${version}`,
      version,
      releaseDate,
      sourceMode: 'live-sync',
      sourceState: 'live',
      updatedAt: new Date().toISOString(),
      sourceSummary: `${tactics.length} tactics · ${parentCount} techniques · ${subCount} sub-techniques · ${groups.length} groups · ${software.length} software · ${mitigations.length} mitigations`,
      ...metaOverrides,
    },
    tactics,
    techniques,
    sharedTacticLinks,
    groups,
    software,
    mitigations,
    vulnerabilities,
  };
}
