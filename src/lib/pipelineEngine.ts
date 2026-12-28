import { BUNDLED_ATTACK_GRAPH } from '../data/mitreSeed.ts';
import type {
  AttackDomain,
  AttackGraphData,
  EdgeRelationship,
  GraphEdge,
  GraphNode,
  SourceStatus,
  SyncRequestOptions,
} from '../types/graph.ts';
import {
  CWE_BYPASS_CONTEXT,
  CWE_CROSSWALK,
  D3FEND_CATALOG,
  OFFICIAL_ENDPOINTS,
  inferTechniquesFromText,
  isAllowedHttpsUrl,
  sanitizeExternalUrl,
  severityFromCvss,
} from './mitreCrosswalk.ts';

interface StixExternalRef {
  source_name?: string;
  external_id?: string;
  url?: string;
}

interface StixObject {
  id: string;
  type: string;
  name?: string;
  description?: string;
  revoked?: boolean;
  x_mitre_deprecated?: boolean;
  x_mitre_is_subtechnique?: boolean;
  x_mitre_platforms?: string[];
  x_mitre_shortname?: string;
  kill_chain_phases?: Array<{ kill_chain_name?: string; phase_name?: string }>;
  external_references?: StixExternalRef[];
  source_ref?: string;
  target_ref?: string;
  relationship_type?: string;
}

interface StixBundle {
  objects?: StixObject[];
}

interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  knownRansomwareCampaignUse?: string;
  cwes?: string[];
}

interface KevFeed {
  catalogVersion?: string;
  vulnerabilities?: KevEntry[];
}

interface NvdCveItem {
  cve?: {
    id?: string;
    descriptions?: Array<{ lang?: string; value?: string }>;
    metrics?: {
      cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
      cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
      cvssMetricV2?: Array<{ cvssData?: { baseScore?: number } }>;
    };
    weaknesses?: Array<{ description?: Array<{ lang?: string; value?: string }> }>;
    published?: string;
  };
}

interface NvdResponse {
  vulnerabilities?: NvdCveItem[];
}

function getMitreExternalId(obj: StixObject): string | undefined {
  const ref = obj.external_references?.find(
    (r) =>
      r.external_id &&
      (r.source_name === 'mitre-attack' ||
        r.source_name === 'mitre-mobile-attack' ||
        r.source_name === 'mitre-ics-attack' ||
        r.source_name === 'capec')
  );
  return ref?.external_id;
}

function getMitreUrl(obj: StixObject, fallback: string): string {
  const ref = obj.external_references?.find((r) => Boolean(r.url));
  return sanitizeExternalUrl(ref?.url ?? fallback);
}

function truncateText(value: string | undefined, max = 320): string {
  if (!value) return '';
  const cleaned = value.replace(/\s+/g, ' ').replace(/\(Citation:[^)]+\)/g, '').trim();
  if (cleaned.length <= max) return cleaned;
  return `${cleaned.slice(0, max - 1).trim()}…`;
}

async function fetchJsonAllowlisted<T>(
  url: string,
  timeoutMs = 15000,
  extraHeaders?: Record<string, string>
): Promise<T> {
  if (!isAllowedHttpsUrl(url)) {
    throw new Error(`Blocked outbound host for URL: ${url}`);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'ATTACK-Graph-Pipeline/1.0',
        ...extraHeaders,
      },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export async function runIngestionPipeline(
  options: SyncRequestOptions,
  mode: 'live-sync' | 'github-actions' = 'live-sync',
  nvdApiKey?: string
): Promise<AttackGraphData> {
  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();
  const sources: SourceStatus[] = [];

  const upsertNode = (node: GraphNode) => {
    if (!node.id || nodeMap.has(node.id)) return;
    nodeMap.set(node.id, node);
  };

  const upsertEdge = (
    source: string,
    target: string,
    relationship: EdgeRelationship,
    label: string,
    weight = 1
  ) => {
    if (!source || !target || source === target) return;
    if (!nodeMap.has(source) || !nodeMap.has(target)) return;
    const id = `${source}__${relationship}__${target}`;
    if (edgeMap.has(id)) return;
    edgeMap.set(id, { id, source, target, relationship, label, weight });
  };

  // Seed a compact core dictionary so crosswalks always resolve cleanly even when partial feeds respond.
  const coreTechniqueIds = new Set<string>();
  const tacticShortnameToId = new Map<string, string>();
  const stixIdToExtId = new Map<string, string>();
  const techMitigationPairs: Array<{ techId: string; mitId: string }> = [];
  const techGroupPairs: Array<{ techId: string; groupId: string }> = [];
  const techSoftwarePairs: Array<{ techId: string; swId: string }> = [];
  let attackVersion = 'STIX 2.1';

  const domainFeeds: Array<{ domain: 'enterprise' | 'mobile' | 'ics'; url: string; label: string; id: string }> = [
    {
      domain: 'enterprise',
      url: OFFICIAL_ENDPOINTS.enterpriseStix,
      label: 'MITRE ATT&CK Enterprise STIX',
      id: 'enterprise-stix',
    },
    {
      domain: 'mobile',
      url: OFFICIAL_ENDPOINTS.mobileStix,
      label: 'MITRE ATT&CK Mobile STIX',
      id: 'mobile-stix',
    },
    {
      domain: 'ics',
      url: OFFICIAL_ENDPOINTS.icsStix,
      label: 'MITRE ATT&CK ICS STIX',
      id: 'ics-stix',
    },
  ];

  // 1. Fetch requested MITRE ATT&CK STIX 2.1 bundles
  const activeDomainFeeds = domainFeeds.filter((f) => options.domains.includes(f.domain));
  for (const feed of activeDomainFeeds) {
    try {
      const bundle = await fetchJsonAllowlisted<StixBundle>(feed.url, 22000);
      const objects = Array.isArray(bundle.objects) ? bundle.objects : [];
      let count = 0;

      for (const obj of objects) {
        if (obj.revoked || obj.x_mitre_deprecated) continue;
        if (obj.type === 'x-mitre-collection') {
          const ver = obj.name?.match(/\d+\.\d+/);
          if (ver) attackVersion = `v${ver[0]} (Live STIX)`;
        }
        const extId = getMitreExternalId(obj);
        if (!extId) continue;

        if (obj.type === 'x-mitre-tactic') {
          stixIdToExtId.set(obj.id, extId);
          if (obj.x_mitre_shortname) {
            tacticShortnameToId.set(`${feed.domain}:${obj.x_mitre_shortname}`, extId);
          }
          upsertNode({
            id: extId,
            label: obj.name ?? extId,
            group: 'tactic',
            domain: feed.domain,
            externalId: extId,
            description: truncateText(obj.description),
            source: `MITRE ATT&CK ${feed.domain.toUpperCase()}`,
            url: getMitreUrl(obj, `https://attack.mitre.org/tactics/${extId}/`),
          });
          count++;
        } else if (obj.type === 'attack-pattern') {
          // Keep the curated high-signal core plus any technique directly targeted by crosswalks
          // so browser graph rendering remains responsive.
          const isPriority =
            extId.startsWith('T1190') ||
            extId.startsWith('T1133') ||
            extId.startsWith('T1195') ||
            extId.startsWith('T1566') ||
            extId.startsWith('T1059') ||
            extId.startsWith('T1203') ||
            extId.startsWith('T1505.003') ||
            extId.startsWith('T1068') ||
            extId.startsWith('T1078') ||
            extId.startsWith('T1539') ||
            extId.startsWith('T1552') ||
            extId.startsWith('T1083') ||
            extId.startsWith('T1005') ||
            extId.startsWith('T1090') ||
            extId.startsWith('T1046') ||
            extId.startsWith('T1550') ||
            extId.startsWith('T1404') ||
            extId.startsWith('T1475') ||
            extId.startsWith('T0866') ||
            extId.startsWith('T0886') ||
            extId.startsWith('T0807') ||
            extId.startsWith('T0859');

          stixIdToExtId.set(obj.id, extId);
          if (!isPriority && coreTechniqueIds.size >= 36) continue;
          if (obj.x_mitre_is_subtechnique && !extId.endsWith('.002') && !extId.endsWith('.003')) continue;

          coreTechniqueIds.add(extId);
          const tactics = (obj.kill_chain_phases ?? [])
            .map((p) => p.phase_name)
            .filter((v): v is string => Boolean(v));

          upsertNode({
            id: extId,
            label: obj.name ?? extId,
            group: obj.x_mitre_is_subtechnique ? 'subtechnique' : 'technique',
            domain: feed.domain,
            externalId: extId,
            description: truncateText(obj.description),
            tactics: tactics.map((t) =>
              t
                .split('-')
                .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
                .join(' ')
            ),
            platforms: obj.x_mitre_platforms,
            source: `MITRE ATT&CK ${feed.domain.toUpperCase()}`,
            url: getMitreUrl(obj, `https://attack.mitre.org/techniques/${extId.replace('.', '/')}/`),
          });

          for (const shortname of tactics) {
            const tacticId = tacticShortnameToId.get(`${feed.domain}:${shortname}`);
            if (tacticId) {
              upsertEdge(extId, tacticId, 'belongs_to_tactic', 'Under tactic');
            }
          }
          count++;
        } else if (obj.type === 'course-of-action') {
          stixIdToExtId.set(obj.id, extId);
          upsertNode({
            id: extId,
            label: obj.name ?? extId,
            group: 'mitigation',
            domain: feed.domain,
            externalId: extId,
            description: truncateText(obj.description),
            source: `MITRE ATT&CK ${feed.domain.toUpperCase()}`,
            url: getMitreUrl(obj, `https://attack.mitre.org/mitigations/${extId}/`),
          });
        } else if (obj.type === 'intrusion-set' && ['G0016', 'G0096', 'G1009', 'G0034', 'G0135', 'G0069', 'G0007', 'G0050'].includes(extId)) {
          stixIdToExtId.set(obj.id, extId);
          upsertNode({
            id: extId,
            label: obj.name ?? extId,
            group: 'group',
            domain: feed.domain,
            externalId: extId,
            description: truncateText(obj.description),
            source: `MITRE ATT&CK ${feed.domain.toUpperCase()}`,
            url: getMitreUrl(obj, `https://attack.mitre.org/groups/${extId}/`),
          });
        } else if ((obj.type === 'malware' || obj.type === 'tool') && ['S0154', 'S1053', 'S0363', 'S0599', 'S0650'].includes(extId)) {
          stixIdToExtId.set(obj.id, extId);
          upsertNode({
            id: extId,
            label: obj.name ?? extId,
            group: 'software',
            domain: feed.domain,
            externalId: extId,
            description: truncateText(obj.description),
            source: `MITRE ATT&CK ${feed.domain.toUpperCase()}`,
            url: getMitreUrl(obj, `https://attack.mitre.org/software/${extId}/`),
          });
        }
      }

      // Wire STIX relationship edges between kept nodes
      for (const obj of objects) {
        if (obj.type !== 'relationship' || obj.revoked || obj.x_mitre_deprecated) continue;
        if (!obj.source_ref || !obj.target_ref) continue;
        const srcId = stixIdToExtId.get(obj.source_ref);
        const tgtId = stixIdToExtId.get(obj.target_ref);
        if (!srcId || !tgtId) continue;

        if (obj.relationship_type === 'mitigates' && nodeMap.has(srcId) && coreTechniqueIds.has(tgtId)) {
          techMitigationPairs.push({ techId: tgtId, mitId: srcId });
        } else if (obj.relationship_type === 'uses' && nodeMap.has(srcId) && coreTechniqueIds.has(tgtId)) {
          const srcNode = nodeMap.get(srcId);
          if (srcNode?.group === 'group') techGroupPairs.push({ techId: tgtId, groupId: srcId });
          if (srcNode?.group === 'software') techSoftwarePairs.push({ techId: tgtId, swId: srcId });
        }
      }

      sources.push({
        id: feed.id,
        name: feed.label,
        url: feed.url,
        status: 'synced',
        itemCount: count,
        fetchedAt: new Date().toISOString(),
      });
    } catch (err) {
      sources.push({
        id: feed.id,
        name: feed.label,
        url: feed.url,
        status: 'cached',
        itemCount: 0,
        message: `Fallback to bundled data (${err instanceof Error ? err.message : 'network unavailable'}).`,
      });
    }
  }

  // Ensure bundled ATT&CK backbone nodes exist for any domain that failed or was offline
  for (const seedNode of BUNDLED_ATTACK_GRAPH.nodes) {
    if (seedNode.group === 'tactic' || seedNode.group === 'technique' || seedNode.group === 'subtechnique' || seedNode.group === 'mitigation' || seedNode.group === 'group' || seedNode.group === 'software') {
      if (seedNode.domain === 'cross' || options.domains.includes(seedNode.domain)) {
        upsertNode(seedNode);
      }
    }
  }

  for (const { techId, mitId } of techMitigationPairs) {
    upsertEdge(techId, mitId, 'mitigated_by', 'Mitigated by');
  }
  for (const { techId, groupId } of techGroupPairs) {
    upsertEdge(groupId, techId, 'used_by', 'Leverages');
  }
  for (const { techId, swId } of techSoftwarePairs) {
    upsertEdge(swId, techId, 'maps_to_technique', 'Executes');
  }

  // 2. Fetch CISA KEV Catalog
  const cvesToMap: Array<{
    cveId: string;
    label: string;
    description: string;
    vendor?: string;
    product?: string;
    dateAdded?: string;
    kev: boolean;
    ransomware: boolean;
    cwes: string[];
    cvss?: number;
    source: string;
    domain: AttackDomain;
  }> = [];

  try {
    const kevFeed = await fetchJsonAllowlisted<KevFeed>(OFFICIAL_ENDPOINTS.cisaKev, 14000);
    const vulns = Array.isArray(kevFeed.vulnerabilities) ? kevFeed.vulnerabilities : [];
    const sorted = [...vulns].sort((a, b) => (b.dateAdded ?? '').localeCompare(a.dateAdded ?? ''));
    const limit = Math.max(10, Math.min(options.maxCves, 120));

    for (const entry of sorted.slice(0, limit)) {
      if (!entry.cveID) continue;
      const text = `${entry.vendorProject ?? ''} ${entry.product ?? ''} ${entry.vulnerabilityName ?? ''} ${entry.shortDescription ?? ''}`.toLowerCase();
      const domain: AttackDomain =
        text.includes('plc') || text.includes('scada') || text.includes('rockwell') || text.includes('siemens') || text.includes('schneider')
          ? 'ics'
          : text.includes('android') || text.includes('ios') || text.includes('iphone') || text.includes('pixel') || text.includes('mali')
            ? 'mobile'
            : 'enterprise';

      cvesToMap.push({
        cveId: entry.cveID,
        label: entry.vulnerabilityName ?? entry.cveID,
        description: truncateText(entry.shortDescription),
        vendor: entry.vendorProject,
        product: entry.product,
        dateAdded: entry.dateAdded,
        kev: true,
        ransomware: entry.knownRansomwareCampaignUse === 'Known',
        cwes: Array.isArray(entry.cwes) ? entry.cwes : [],
        source: 'CISA KEV',
        domain,
      });
    }

    sources.push({
      id: 'cisa-kev',
      name: 'CISA Known Exploited Vulnerabilities',
      url: OFFICIAL_ENDPOINTS.cisaKev,
      status: 'synced',
      itemCount: cvesToMap.length,
      message: `Catalog v${kevFeed.catalogVersion ?? 'latest'}`,
      fetchedAt: new Date().toISOString(),
    });
  } catch (err) {
    sources.push({
      id: 'cisa-kev',
      name: 'CISA Known Exploited Vulnerabilities',
      url: OFFICIAL_ENDPOINTS.cisaKev,
      status: 'cached',
      itemCount: 0,
      message: `Fallback to bundled KEV records (${err instanceof Error ? err.message : 'unavailable'}).`,
    });
  }

  // 3. Optionally enrich / add recent high-severity CVEs from NVD API 2.0
  if (options.includeNvd) {
    try {
      const nvdHeaders = nvdApiKey ? { apiKey: nvdApiKey } : undefined;
      const nvdUrl = `${OFFICIAL_ENDPOINTS.nvdCves}?resultsPerPage=25&cvssV3Severity=CRITICAL`;
      const nvdData = await fetchJsonAllowlisted<NvdResponse>(nvdUrl, 15000, nvdHeaders);
      const items = Array.isArray(nvdData.vulnerabilities) ? nvdData.vulnerabilities : [];
      let enriched = 0;

      for (const item of items) {
        const cve = item.cve;
        if (!cve?.id) continue;
        const desc = cve.descriptions?.find((d) => d.lang === 'en')?.value ?? '';
        const cvss =
          cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
          cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
          cve.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;
        const cwes = (cve.weaknesses ?? [])
          .flatMap((w) => w.description ?? [])
          .map((d) => d.value ?? '')
          .filter((v) => /^CWE-\d+$/.test(v));

        const existing = cvesToMap.find((c) => c.cveId === cve.id);
        if (existing) {
          if (typeof cvss === 'number') existing.cvss = cvss;
          existing.cwes = Array.from(new Set([...existing.cwes, ...cwes]));
          existing.source = 'CISA KEV / NVD';
        } else if (cvesToMap.length < options.maxCves + 15) {
          cvesToMap.push({
            cveId: cve.id,
            label: `${cve.id} Critical Vulnerability`,
            description: truncateText(desc),
            dateAdded: cve.published?.slice(0, 10),
            kev: false,
            ransomware: false,
            cwes,
            cvss,
            source: 'NIST NVD',
            domain: inferTechniquesFromText(desc)[0]?.startsWith('T08') ? 'ics' : 'enterprise',
          });
        }
        enriched++;
      }

      sources.push({
        id: 'nvd-api',
        name: 'NIST NVD CVE API 2.0',
        url: OFFICIAL_ENDPOINTS.nvdCves,
        status: 'synced',
        itemCount: enriched,
        fetchedAt: new Date().toISOString(),
      });
    } catch (err) {
      sources.push({
        id: 'nvd-api',
        name: 'NIST NVD CVE API 2.0',
        url: OFFICIAL_ENDPOINTS.nvdCves,
        status: 'cached',
        itemCount: 0,
        message: `Skipped live enrichment (${err instanceof Error ? err.message : 'rate limited'}).`,
      });
    }
  } else {
    sources.push({
      id: 'nvd-api',
      name: 'NIST NVD CVE API 2.0',
      url: OFFICIAL_ENDPOINTS.nvdCves,
      status: 'skipped',
      itemCount: 0,
      message: 'Disabled in sync options.',
    });
  }

  // Fallback to bundled CVEs if live KEV/NVD returned nothing
  if (cvesToMap.length === 0) {
    for (const seedNode of BUNDLED_ATTACK_GRAPH.nodes) {
      if (seedNode.group === 'cve') {
        upsertNode(seedNode);
      }
    }
  }

  // 4. Optional MITRE CWE REST API verification
  const cweNames = new Map<string, string>();
  if (options.includeCwe) {
    const sampleIds = Object.keys(CWE_CROSSWALK)
      .slice(0, 12)
      .map((k) => k.replace('CWE-', ''))
      .join(',');
    try {
      const cweResp = await fetchJsonAllowlisted<{ Weaknesses?: Array<{ ID: string; Name: string }> }>(
        `${OFFICIAL_ENDPOINTS.cweApi}/${sampleIds}`,
        10000
      );
      const list = Array.isArray(cweResp.Weaknesses) ? cweResp.Weaknesses : [];
      for (const w of list) {
        if (w.ID && w.Name) cweNames.set(`CWE-${w.ID}`, w.Name);
      }
      sources.push({
        id: 'mitre-cwe',
        name: 'MITRE CWE API',
        url: OFFICIAL_ENDPOINTS.cweApi,
        status: cweNames.size > 0 ? 'synced' : 'cached',
        itemCount: cweNames.size || Object.keys(CWE_CROSSWALK).length,
        fetchedAt: new Date().toISOString(),
      });
    } catch {
      sources.push({
        id: 'mitre-cwe',
        name: 'MITRE CWE API',
        url: OFFICIAL_ENDPOINTS.cweApi,
        status: 'cached',
        itemCount: Object.keys(CWE_CROSSWALK).length,
        message: 'Using verified CWE crosswalk table.',
      });
    }
  }

  // 5. Optional MITRE CAPEC STIX reachability check
  if (options.includeCapec) {
    try {
      const capecBundle = await fetchJsonAllowlisted<StixBundle>(OFFICIAL_ENDPOINTS.capecStix, 14000);
      const capecCount = (capecBundle.objects ?? []).filter((o) => o.type === 'attack-pattern' && !o.x_mitre_deprecated).length;
      for (const obj of capecBundle.objects ?? []) {
        if (obj.type !== 'attack-pattern' || obj.x_mitre_deprecated) continue;
        const extId = getMitreExternalId(obj);
        if (!extId || !extId.startsWith('CAPEC-')) continue;
        const inCrosswalk = Object.values(CWE_CROSSWALK).some((entry) => entry.capecIds.includes(extId));
        if (!inCrosswalk) continue;
        upsertNode({
          id: extId,
          label: obj.name ?? extId,
          group: 'capec',
          domain: 'cross',
          externalId: extId,
          description: truncateText(obj.description),
          source: 'MITRE CAPEC',
          url: getMitreUrl(obj, `https://capec.mitre.org/data/definitions/${extId.replace('CAPEC-', '')}.html`),
        });
      }
      sources.push({
        id: 'mitre-capec',
        name: 'MITRE CAPEC STIX',
        url: OFFICIAL_ENDPOINTS.capecStix,
        status: 'synced',
        itemCount: capecCount,
        fetchedAt: new Date().toISOString(),
      });
    } catch {
      sources.push({
        id: 'mitre-capec',
        name: 'MITRE CAPEC STIX',
        url: OFFICIAL_ENDPOINTS.capecStix,
        status: 'cached',
        itemCount: 9,
        message: 'Using bundled CAPEC crosswalk definitions.',
      });
    }
  }

  // 6. Wire D3FEND countermeasures
  if (options.includeD3fend) {
    let liveD3 = false;
    try {
      await fetchJsonAllowlisted<unknown>(OFFICIAL_ENDPOINTS.d3fendApi, 9000);
      liveD3 = true;
    } catch {
      liveD3 = false;
    }
    for (const d3 of D3FEND_CATALOG) {
      upsertNode({
        id: d3.id,
        label: d3.name,
        group: 'd3fend',
        domain: 'cross',
        externalId: d3.id,
        description: d3.description,
        tactics: [d3.tactic],
        source: 'MITRE D3FEND',
        url: d3.url,
      });
      for (const techId of d3.mitigatesTechniques) {
        upsertEdge(techId, d3.id, 'defended_by', 'Defended by');
      }
    }
    sources.push({
      id: 'mitre-d3fend',
      name: 'MITRE D3FEND Ontology',
      url: OFFICIAL_ENDPOINTS.d3fendApi,
      status: liveD3 ? 'synced' : 'cached',
      itemCount: D3FEND_CATALOG.length,
      message: liveD3 ? 'Live ontology verified.' : 'Using mapped D3FEND catalog.',
      fetchedAt: new Date().toISOString(),
    });
  }

  // 6b. Optionally enrich CVEs with FIRST.org EPSS exploit prediction scores
  const epssMap = new Map<string, { epss: number; percentile: number }>();
  if (options.includeEpss !== false && cvesToMap.length > 0) {
    try {
      const cveList = cvesToMap.map((c) => c.cveId).slice(0, 80);
      const epssUrl = `${OFFICIAL_ENDPOINTS.epssApi}?cve=${encodeURIComponent(cveList.join(','))}`;
      const epssResp = await fetchJsonAllowlisted<{
        data?: Array<{ cve?: string; epss?: string; percentile?: string }>;
      }>(epssUrl, 12000);
      const rows = Array.isArray(epssResp.data) ? epssResp.data : [];
      for (const r of rows) {
        if (!r.cve) continue;
        const epss = Number(r.epss);
        const percentile = Number(r.percentile);
        if (Number.isFinite(epss)) {
          epssMap.set(r.cve, {
            epss,
            percentile: Number.isFinite(percentile) ? percentile : 0,
          });
        }
      }
      sources.push({
        id: 'first-epss',
        name: 'FIRST.org EPSS API',
        url: OFFICIAL_ENDPOINTS.epssApi,
        status: epssMap.size > 0 ? 'synced' : 'cached',
        itemCount: epssMap.size,
        fetchedAt: new Date().toISOString(),
      });
    } catch {
      sources.push({
        id: 'first-epss',
        name: 'FIRST.org EPSS API',
        url: OFFICIAL_ENDPOINTS.epssApi,
        status: 'cached',
        itemCount: 0,
        message: 'Fallback to baseline EPSS scores where available.',
      });
    }
  }

  // 7. Insert CVEs and link through CWE -> CAPEC -> ATT&CK Techniques
  for (const item of cvesToMap) {
    if (item.domain !== 'cross' && !options.domains.includes(item.domain)) continue;
    const cvss = item.cvss ?? (item.kev ? 8.8 : 7.5);
    const liveEpss = epssMap.get(item.cveId);
    const seedMatch = BUNDLED_ATTACK_GRAPH.nodes.find((n) => n.id === item.cveId);
    upsertNode({
      id: item.cveId,
      label: item.label,
      group: 'cve',
      domain: item.domain,
      externalId: item.cveId,
      description: item.description,
      severity: severityFromCvss(cvss),
      cvss,
      kev: item.kev,
      ransomware: item.ransomware,
      vendor: item.vendor,
      product: item.product,
      dateAdded: item.dateAdded,
      epss: liveEpss?.epss ?? seedMatch?.epss,
      epssPercentile: liveEpss?.percentile ?? seedMatch?.epssPercentile,
      source: item.source,
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cveId)}`,
    });

    let mappedAnyTech = false;
    for (const cweId of item.cwes) {
      const crosswalk = CWE_CROSSWALK[cweId];
      if (!crosswalk) continue;
      if (options.includeCwe) {
        upsertNode({
          id: cweId,
          label: cweNames.get(cweId) ?? crosswalk.name,
          group: 'cwe',
          domain: 'cross',
          externalId: cweId,
          description: `${cweId} — ${cweNames.get(cweId) ?? crosswalk.name}.`,
          bypassContext: CWE_BYPASS_CONTEXT[cweId],
          source: 'MITRE CWE',
          url: `https://cwe.mitre.org/data/definitions/${cweId.replace('CWE-', '')}.html`,
        });
        upsertEdge(item.cveId, cweId, 'exploits_weakness', 'Exploits weakness');
      }

      if (options.includeCapec) {
        for (const capecId of crosswalk.capecIds) {
          const seedCapec = BUNDLED_ATTACK_GRAPH.nodes.find((n) => n.id === capecId);
          if (seedCapec) upsertNode(seedCapec);
          else {
            upsertNode({
              id: capecId,
              label: capecId,
              group: 'capec',
              domain: 'cross',
              externalId: capecId,
              description: `MITRE CAPEC attack pattern associated with ${cweId}.`,
              source: 'MITRE CAPEC',
              url: `https://capec.mitre.org/data/definitions/${capecId.replace('CAPEC-', '')}.html`,
            });
          }
          if (options.includeCwe) {
            upsertEdge(cweId, capecId, 'enables_pattern', 'Enables pattern');
          }
          for (const techId of crosswalk.techniqueIds) {
            if (nodeMap.has(techId)) {
              upsertEdge(capecId, techId, 'maps_to_technique', 'Maps to technique');
              mappedAnyTech = true;
            }
          }
        }
      }

      for (const techId of crosswalk.techniqueIds) {
        if (nodeMap.has(techId) && !options.includeCapec) {
          upsertEdge(item.cveId, techId, 'maps_to_technique', 'Maps to technique');
          mappedAnyTech = true;
        }
      }
    }

    if (!mappedAnyTech) {
      const inferred = inferTechniquesFromText(`${item.label} ${item.description} ${item.vendor ?? ''} ${item.product ?? ''}`, item.domain);
      for (const techId of inferred) {
        if (nodeMap.has(techId)) {
          upsertEdge(item.cveId, techId, 'maps_to_technique', 'Inferred technique');
        }
      }
    }
  }

  // Ensure bundled mitigation/tactic/edge links are preserved for fallback backbone
  for (const seedNode of BUNDLED_ATTACK_GRAPH.nodes) {
    if (
      (options.includeCwe && seedNode.group === 'cwe') ||
      (options.includeCapec && seedNode.group === 'capec') ||
      (options.includeD3fend && seedNode.group === 'd3fend')
    ) {
      if (nodeMap.size < 180) upsertNode(seedNode);
    }
  }
  for (const seedEdge of BUNDLED_ATTACK_GRAPH.edges) {
    upsertEdge(seedEdge.source, seedEdge.target, seedEdge.relationship, seedEdge.label, seedEdge.weight);
  }

  // Drop orphan CWE/CAPEC/Mitigation nodes that have no edges when live CVEs replaced bundled CVEs
  const connectedIds = new Set<string>();
  for (const e of edgeMap.values()) {
    connectedIds.add(e.source);
    connectedIds.add(e.target);
  }
  const finalNodes = Array.from(nodeMap.values()).filter(
    (n) => connectedIds.has(n.id) || n.group === 'cve' || n.group === 'tactic'
  );
  const finalIds = new Set(finalNodes.map((n) => n.id));
  const finalEdges = Array.from(edgeMap.values()).filter(
    (e) => finalIds.has(e.source) && finalIds.has(e.target)
  );

  return {
    metadata: {
      title: 'MITRE ATT&CK Vulnerability Graph',
      generatedAt: new Date().toISOString(),
      pipelineMode: mode,
      domains: [...options.domains, 'cross'],
      attackVersion,
      nodeCount: finalNodes.length,
      edgeCount: finalEdges.length,
      sources,
    },
    nodes: finalNodes,
    edges: finalEdges,
  };
}
