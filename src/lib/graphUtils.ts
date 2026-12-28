import type {
  AttackDomain,
  AttackGraphData,
  EdgeRelationship,
  FilterState,
  GraphEdge,
  GraphNode,
  NodeGroup,
} from '../types/graph.ts';
import {
  inferTechniquesFromText,
  sanitizeExternalUrl,
  severityFromCvss,
} from './mitreCrosswalk.ts';

const VALID_GROUPS = new Set<NodeGroup>([
  'cve',
  'cwe',
  'capec',
  'technique',
  'subtechnique',
  'tactic',
  'mitigation',
  'd3fend',
  'group',
  'software',
]);

const VALID_DOMAINS = new Set<AttackDomain>(['enterprise', 'mobile', 'ics', 'cross']);

const VALID_RELS = new Set<EdgeRelationship>([
  'exploits_weakness',
  'enables_pattern',
  'maps_to_technique',
  'belongs_to_tactic',
  'mitigated_by',
  'defended_by',
  'subtechnique_of',
  'used_by',
  'uses_software',
]);

export function createDefaultFilters(): FilterState {
  return {
    search: '',
    domains: {
      enterprise: true,
      mobile: true,
      ics: true,
      cross: true,
    },
    groups: {
      cve: true,
      cwe: true,
      capec: true,
      technique: true,
      subtechnique: true,
      tactic: true,
      mitigation: true,
      d3fend: true,
      group: true,
      software: true,
    },
    minCvss: 0,
    minEpss: 0,
    kevOnly: false,
    ransomwareOnly: false,
    tacticFilter: null,
    mitigationFocus: null,
  };
}

export function filterGraphData(
  graph: AttackGraphData,
  filters: FilterState
): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const query = filters.search.trim().toLowerCase();

  // First determine nodes matching direct attribute filters
  const tacticMatchedTechniques = new Set<string>();
  if (filters.tacticFilter) {
    const tacticId = filters.tacticFilter;
    for (const edge of graph.edges) {
      if (edge.relationship === 'belongs_to_tactic' && edge.target === tacticId) {
        tacticMatchedTechniques.add(edge.source);
      }
    }
    tacticMatchedTechniques.add(tacticId);
  }

  // If filtering by mitigation focus, find its 2-hop upstream neighborhood (tech -> capec/cwe -> cve)
  const mitigationScope = new Set<string>();
  if (filters.mitigationFocus) {
    const queue = [filters.mitigationFocus];
    const visited = new Set<string>([filters.mitigationFocus]);
    const revAdj = new Map<string, string[]>();
    for (const e of graph.edges) {
      const arr = revAdj.get(e.target) ?? [];
      arr.push(e.source);
      revAdj.set(e.target, arr);
    }
    let depth = 0;
    let levelCount = queue.length;
    while (queue.length > 0 && depth < 4) {
      const curr = queue.shift()!;
      mitigationScope.add(curr);
      for (const prev of revAdj.get(curr) ?? []) {
        if (!visited.has(prev)) {
          visited.add(prev);
          queue.push(prev);
        }
      }
      levelCount--;
      if (levelCount === 0) {
        depth++;
        levelCount = queue.length;
      }
    }
  }

  let baseNodes = graph.nodes.filter((node) => {
    if (!filters.domains[node.domain]) return false;
    if (!filters.groups[node.group]) return false;
    if (filters.mitigationFocus && !mitigationScope.has(node.id)) return false;

    if (node.group === 'cve') {
      if ((node.cvss ?? 0) < filters.minCvss) return false;
      if (filters.minEpss > 0 && ((node.epss ?? 0) * 100) < filters.minEpss) return false;
      if (filters.kevOnly && !node.kev) return false;
      if (filters.ransomwareOnly && !node.ransomware) return false;
    }
    return true;
  });

  if (filters.tacticFilter) {
    const allowedByTactic = new Set<string>(tacticMatchedTechniques);
    // Walk upstream from matched techniques to keep connected CVEs/CWEs/CAPECs and downstream mitigations
    const revAdj = new Map<string, string[]>();
    const fwdAdj = new Map<string, string[]>();
    for (const e of graph.edges) {
      const r = revAdj.get(e.target) ?? [];
      r.push(e.source);
      revAdj.set(e.target, r);
      const f = fwdAdj.get(e.source) ?? [];
      f.push(e.target);
      fwdAdj.set(e.source, f);
    }
    const queue = Array.from(tacticMatchedTechniques).map((id) => ({ id, depth: 0 }));
    while (queue.length > 0) {
      const { id, depth } = queue.shift()!;
      if (depth >= 3) continue;
      for (const prev of revAdj.get(id) ?? []) {
        if (!allowedByTactic.has(prev)) {
          allowedByTactic.add(prev);
          queue.push({ id: prev, depth: depth + 1 });
        }
      }
      for (const next of fwdAdj.get(id) ?? []) {
        if (depth === 0 && !allowedByTactic.has(next)) {
          allowedByTactic.add(next);
        }
      }
    }
    baseNodes = baseNodes.filter((n) => allowedByTactic.has(n.id));
  }

  if (query.length > 0) {
    const directHits = new Set<string>();
    for (const n of baseNodes) {
      const hay = `${n.id} ${n.externalId} ${n.label} ${n.description} ${n.vendor ?? ''} ${n.product ?? ''} ${n.source}`.toLowerCase();
      if (hay.includes(query)) directHits.add(n.id);
    }
    // Keep 1-hop neighbors of search hits so graph context stays intact
    const neighborHits = new Set<string>(directHits);
    for (const e of graph.edges) {
      if (directHits.has(e.source)) neighborHits.add(e.target);
      if (directHits.has(e.target)) neighborHits.add(e.source);
    }
    baseNodes = baseNodes.filter((n) => neighborHits.has(n.id));
  }

  const nodeIds = new Set(baseNodes.map((n) => n.id));
  const filteredEdges = graph.edges.filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target));

  return { nodes: baseNodes, edges: filteredEdges };
}

export interface MitigationTrace {
  startNodeId: string;
  nodeIds: Set<string>;
  edgeIds: Set<string>;
  mitigationIds: string[];
  d3fendIds: string[];
  techniqueIds: string[];
  paths: string[][];
}

export function traceMitigationPaths(
  startNodeId: string,
  nodes: GraphNode[],
  edges: GraphEdge[]
): MitigationTrace {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const startNode = byId.get(startNodeId);
  const result: MitigationTrace = {
    startNodeId,
    nodeIds: new Set([startNodeId]),
    edgeIds: new Set(),
    mitigationIds: [],
    d3fendIds: [],
    techniqueIds: [],
    paths: [],
  };

  if (!startNode) return result;

  const fwd = new Map<string, GraphEdge[]>();
  const rev = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    const f = fwd.get(e.source) ?? [];
    f.push(e);
    fwd.set(e.source, f);
    const r = rev.get(e.target) ?? [];
    r.push(e);
    rev.set(e.target, r);
  }

  // If starting from a mitigation or D3FEND node, walk upstream toward CVEs
  const isDefense = startNode.group === 'mitigation' || startNode.group === 'd3fend';
  const maxDepth = 5;

  const dfs = (currId: string, pathNodes: string[], pathEdges: string[], depth: number) => {
    const currNode = byId.get(currId);
    if (!currNode) return;

    const reachedTarget = isDefense
      ? currNode.group === 'cve'
      : currNode.group === 'mitigation' || currNode.group === 'd3fend';

    if (reachedTarget && pathNodes.length > 1) {
      result.paths.push([...pathNodes]);
      for (const nid of pathNodes) result.nodeIds.add(nid);
      for (const eid of pathEdges) result.edgeIds.add(eid);
      return;
    }

    if (depth >= maxDepth || result.paths.length >= 24) return;

    const nextEdges = isDefense ? (rev.get(currId) ?? []) : (fwd.get(currId) ?? []);
    for (const e of nextEdges) {
      const nextId = isDefense ? e.source : e.target;
      if (pathNodes.includes(nextId)) continue;
      if (e.relationship === 'belongs_to_tactic') continue;
      dfs(nextId, [...pathNodes, nextId], [...pathEdges, e.id], depth + 1);
    }
  };

  dfs(startNodeId, [startNodeId], [], 0);

  // If no multi-hop path to defense/CVE was found (e.g., isolated tactic or group), show direct neighborhood
  if (result.paths.length === 0) {
    for (const e of [...(fwd.get(startNodeId) ?? []), ...(rev.get(startNodeId) ?? [])]) {
      result.edgeIds.add(e.id);
      result.nodeIds.add(e.source);
      result.nodeIds.add(e.target);
    }
  }

  for (const nid of result.nodeIds) {
    const n = byId.get(nid);
    if (!n) continue;
    if (n.group === 'mitigation') result.mitigationIds.push(n.id);
    if (n.group === 'd3fend') result.d3fendIds.push(n.id);
    if (n.group === 'technique' || n.group === 'subtechnique') result.techniqueIds.push(n.id);
  }

  return result;
}

export function validateAndNormalizeUploadedJson(rawText: string): AttackGraphData {
  if (rawText.length > 5_000_000) {
    throw new Error('File exceeds the 5 MB upload limit.');
  }
  const parsed = JSON.parse(rawText) as Record<string, unknown>;
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Uploaded JSON must be an object with top-level "nodes" and "edges" arrays.');
  }
  const rawNodes = parsed.nodes;
  const rawEdges = parsed.edges;
  if (!Array.isArray(rawNodes) || !Array.isArray(rawEdges)) {
    throw new Error('JSON must contain top-level "nodes" and "edges" arrays.');
  }
  if (rawNodes.length === 0) {
    throw new Error('Uploaded graph contains zero nodes.');
  }

  const nodes: GraphNode[] = [];
  const seenIds = new Set<string>();
  for (const item of rawNodes.slice(0, 1500)) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const id = String(rec.id ?? '').trim();
    if (!id || seenIds.has(id)) continue;
    seenIds.add(id);

    const rawGroup = String(rec.group ?? 'cve').toLowerCase() as NodeGroup;
    const group: NodeGroup = VALID_GROUPS.has(rawGroup) ? rawGroup : 'cve';

    const rawDomain = String(rec.domain ?? 'enterprise').toLowerCase() as AttackDomain;
    const domain: AttackDomain = VALID_DOMAINS.has(rawDomain) ? rawDomain : 'enterprise';

    const cvssVal = typeof rec.cvss === 'number' && Number.isFinite(rec.cvss) ? rec.cvss : undefined;
    const epssVal = typeof rec.epss === 'number' && Number.isFinite(rec.epss) ? rec.epss : undefined;
    const epssPctVal =
      typeof rec.epssPercentile === 'number' && Number.isFinite(rec.epssPercentile)
        ? rec.epssPercentile
        : undefined;
    nodes.push({
      id,
      label: String(rec.label ?? id).slice(0, 140),
      group,
      domain,
      externalId: String(rec.externalId ?? id).slice(0, 64),
      description: String(rec.description ?? '').slice(0, 600),
      severity: cvssVal !== undefined ? severityFromCvss(cvssVal) : undefined,
      cvss: cvssVal,
      epss: epssVal,
      epssPercentile: epssPctVal,
      bypassContext: rec.bypassContext ? String(rec.bypassContext).slice(0, 280) : undefined,
      kev: Boolean(rec.kev),
      ransomware: Boolean(rec.ransomware),
      vendor: rec.vendor ? String(rec.vendor).slice(0, 80) : undefined,
      product: rec.product ? String(rec.product).slice(0, 80) : undefined,
      dateAdded: rec.dateAdded ? String(rec.dateAdded).slice(0, 32) : undefined,
      source: String(rec.source ?? 'Custom JSON Upload').slice(0, 80),
      url: sanitizeExternalUrl(typeof rec.url === 'string' ? rec.url : undefined),
    });
  }

  const edges: GraphEdge[] = [];
  const seenEdges = new Set<string>();
  for (const item of rawEdges.slice(0, 4000)) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const source = String(rec.source ?? '').trim();
    const target = String(rec.target ?? '').trim();
    if (!source || !target || !seenIds.has(source) || !seenIds.has(target)) continue;

    const rawRel = String(rec.relationship ?? 'maps_to_technique').toLowerCase() as EdgeRelationship;
    const relationship: EdgeRelationship = VALID_RELS.has(rawRel) ? rawRel : 'maps_to_technique';
    const id = `${source}__${relationship}__${target}`;
    if (seenEdges.has(id)) continue;
    seenEdges.add(id);

    edges.push({
      id,
      source,
      target,
      relationship,
      label: String(rec.label ?? relationship.replace(/_/g, ' ')).slice(0, 64),
      weight: typeof rec.weight === 'number' && Number.isFinite(rec.weight) ? rec.weight : 1,
    });
  }

  return {
    metadata: {
      title: String((parsed.metadata as Record<string, unknown> | undefined)?.title ?? 'Custom Uploaded Graph'),
      generatedAt: new Date().toISOString(),
      pipelineMode: 'custom-upload',
      domains: ['enterprise', 'mobile', 'ics', 'cross'],
      attackVersion: 'Custom Import',
      nodeCount: nodes.length,
      edgeCount: edges.length,
      sources: [
        {
          id: 'custom-upload',
          name: 'Custom Flat JSON Upload',
          url: '',
          status: 'synced',
          itemCount: nodes.length,
          message: `Imported ${nodes.length} nodes and ${edges.length} edges.`,
          fetchedAt: new Date().toISOString(),
        },
      ],
    },
    nodes,
    edges,
  };
}

function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

export function parseVulnerabilityCsvToMerge(
  csvText: string,
  baseGraph: AttackGraphData
): { nodes: GraphNode[]; edges: GraphEdge[]; addedCount: number } {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) {
    throw new Error('CSV must include a header row and at least one vulnerability row.');
  }

  const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase());
  const idx = (names: string[]) => headers.findIndex((h) => names.includes(h));
  const idCol = idx(['id', 'cve', 'cve_id', 'cveid']);
  const titleCol = idx(['title', 'label', 'name', 'summary']);
  const descCol = idx(['description', 'details']);
  const cvssCol = idx(['cvss', 'score']);
  const cweCol = idx(['cwe', 'cwe_id']);
  const vendorCol = idx(['vendor']);
  const productCol = idx(['product']);
  const kevCol = idx(['kev', 'exploited']);

  if (idCol === -1) {
    throw new Error('CSV requires an "id" or "cve" column.');
  }

  const existingIds = new Set(baseGraph.nodes.map((n) => n.id));
  const newNodes: GraphNode[] = [];
  const newEdges: GraphEdge[] = [];

  for (const line of lines.slice(1, 250)) {
    const cols = splitCsvLine(line);
    const id = cols[idCol]?.trim();
    if (!id) continue;
    const label = (titleCol >= 0 ? cols[titleCol] : '') || id;
    const description = (descCol >= 0 ? cols[descCol] : '') || `Imported vulnerability record for ${id}.`;
    const cvssRaw = cvssCol >= 0 ? Number(cols[cvssCol]) : NaN;
    const cvss = Number.isFinite(cvssRaw) ? cvssRaw : 7.5;
    const cweId = cweCol >= 0 ? cols[cweCol]?.trim().toUpperCase() : '';
    const kev = kevCol >= 0 ? ['true', 'yes', '1', 'known'].includes(cols[kevCol].toLowerCase()) : false;

    if (!existingIds.has(id)) {
      newNodes.push({
        id,
        label,
        group: 'cve',
        domain: 'enterprise',
        externalId: id,
        description,
        cvss,
        severity: severityFromCvss(cvss),
        kev,
        vendor: vendorCol >= 0 ? cols[vendorCol] : undefined,
        product: productCol >= 0 ? cols[productCol] : undefined,
        source: 'CSV Import',
        url: id.startsWith('CVE-')
          ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`
          : 'https://attack.mitre.org/',
      });
      existingIds.add(id);
    }

    if (cweId && existingIds.has(cweId)) {
      newEdges.push({
        id: `${id}__exploits_weakness__${cweId}`,
        source: id,
        target: cweId,
        relationship: 'exploits_weakness',
        label: 'Exploits weakness',
        weight: 1,
      });
    } else {
      const inferred = inferTechniquesFromText(`${label} ${description}`);
      for (const techId of inferred) {
        if (existingIds.has(techId)) {
          newEdges.push({
            id: `${id}__maps_to_technique__${techId}`,
            source: id,
            target: techId,
            relationship: 'maps_to_technique',
            label: 'Inferred technique',
            weight: 1,
          });
        }
      }
    }
  }

  return { nodes: newNodes, edges: newEdges, addedCount: newNodes.length };
}

export function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function exportNodesToCsv(nodes: GraphNode[]): string {
  const headers = ['id', 'label', 'group', 'domain', 'externalId', 'severity', 'cvss', 'epss', 'kev', 'vendor', 'product', 'source', 'url'];
  const esc = (v: unknown) => {
    const s = String(v ?? '');
    if (s.includes(',') || s.includes('"') || s.includes('\n')) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };
  const rows = [headers.join(',')];
  for (const n of nodes) {
    rows.push(
      [
        n.id,
        n.label,
        n.group,
        n.domain,
        n.externalId,
        n.severity ?? '',
        n.cvss ?? '',
        typeof n.epss === 'number' ? n.epss.toFixed(4) : '',
        n.kev ? 'true' : 'false',
        n.vendor ?? '',
        n.product ?? '',
        n.source,
        n.url,
      ]
        .map(esc)
        .join(',')
    );
  }
  return rows.join('\n');
}
