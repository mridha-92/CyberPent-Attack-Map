import { extractVulnerabilitiesFromGraph } from '../data/attackMapSeed.ts';
import { EMBEDDED_STIX_SNAPSHOT } from '../data/embeddedAttackSnapshot.ts';
import type { AttackMapDataset } from '../types/attackMap.ts';
import type { AttackGraphData } from '../types/graph.ts';
import {
  mergeDomainPayloads,
  normalizeDomainStixBundle,
  type StixBundle,
} from './attackStixNormalizer.ts';

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

export function mergeFlatGraphIntoDataset(
  graph: AttackGraphData,
  sourceMode: 'live-sync' | 'flat-json',
  baseDataset: AttackMapDataset = EMBEDDED_STIX_SNAPSHOT
): AttackMapDataset {
  const vulns = extractVulnerabilitiesFromGraph(graph);
  return {
    ...baseDataset,
    meta: {
      ...baseDataset.meta,
      title: graph.metadata.title || baseDataset.meta.title,
      sourceMode,
      updatedAt: graph.metadata.generatedAt || new Date().toISOString(),
      sourceSummary: `${baseDataset.meta.version} · ${vulns.length} linked CVEs.`,
    },
    vulnerabilities: vulns,
  };
}

export function parseUploadedJsonToDataset(rawText: string, fileSize: number): AttackMapDataset {
  if (fileSize > MAX_UPLOAD_BYTES) {
    throw new Error('File exceeds the 50 MB client-side parsing limit.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Invalid JSON file. Please provide a valid MITRE STIX 2.1 bundle or flat graph JSON.');
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('JSON root must be an object.');
  }

  const record = parsed as Record<string, unknown>;

  if (Array.isArray(record.nodes) && Array.isArray(record.edges)) {
    const graph = parsed as AttackGraphData;
    return mergeFlatGraphIntoDataset(
      {
        metadata: graph.metadata ?? {
          title: 'Uploaded Flat Graph',
          generatedAt: new Date().toISOString(),
          pipelineMode: 'custom-upload',
          domains: ['enterprise', 'mobile', 'ics'],
          attackVersion: 'custom',
          nodeCount: graph.nodes.length,
          edgeCount: graph.edges.length,
          sources: [],
        },
        nodes: graph.nodes,
        edges: graph.edges,
      },
      'flat-json'
    );
  }

  if (record.type === 'bundle' && Array.isArray(record.objects)) {
    const bundle = parsed as StixBundle;
    const normalized = normalizeDomainStixBundle(bundle, 'enterprise', 'STIX 2.1', {
      maxDescription: 260,
      maxGroups: 80,
      maxSoftware: 80,
      maxMitigations: 60,
    });
    return mergeDomainPayloads([normalized], EMBEDDED_STIX_SNAPSHOT.vulnerabilities, {
      title: `Uploaded STIX 2.1 (${normalized.version})`,
      sourceMode: 'stix-upload',
      sourceState: 'live',
      updatedAt: new Date().toISOString(),
    });
  }

  throw new Error('Unsupported JSON format. Upload a MITRE STIX 2.1 bundle or flat { nodes, edges } graph JSON.');
}

export function sanitizeHref(url: string | undefined): string {
  if (!url) return 'https://attack.mitre.org/';
  try {
    const u = new URL(url);
    if (u.protocol === 'https:' || u.protocol === 'http:') return u.toString();
  } catch {
    // Fallback
  }
  return 'https://attack.mitre.org/';
}
