import { KnowledgeGraphQueryEngine } from './knowledgeGraphQuery.ts';
import type {
  KgCompactEdgesShard,
  KgDetailShard,
  KgManifest,
  KgSearchIndexShard,
} from '../types/kgQuery.ts';

const basePath = () => {
  const b = (import.meta as { env?: { BASE_URL?: string } }).env?.BASE_URL ?? '/';
  return b.endsWith('/') ? b : `${b}/`;
};

let cachedPromise: Promise<KnowledgeGraphQueryEngine> | null = null;
const detailShardCache = new Map<string, KgDetailShard>();
const detailShardInflight = new Map<string, Promise<KgDetailShard | null>>();

/**
 * Loads the compact static knowledge graph shards (manifest + search-index + edges-compact)
 * directly from public/data/kg/ — works identically on GitHub Pages and local Express.
 */
export function loadKgEngine(): Promise<KnowledgeGraphQueryEngine> {
  if (cachedPromise) return cachedPromise;
  const root = `${basePath()}data/kg`;

  cachedPromise = (async () => {
    const [mRes, sRes, eRes] = await Promise.all([
      fetch(`${root}/manifest.json`, { cache: 'default' }),
      fetch(`${root}/search-index.json`, { cache: 'default' }),
      fetch(`${root}/edges-compact.json`, { cache: 'default' }),
    ]);
    if (!mRes.ok || !sRes.ok || !eRes.ok) {
      throw new Error('Unable to load knowledge graph shards.');
    }
    const [manifest, searchIndex, compactEdges] = (await Promise.all([
      mRes.json(),
      sRes.json(),
      eRes.json(),
    ])) as [KgManifest, KgSearchIndexShard, KgCompactEdgesShard];

    return new KnowledgeGraphQueryEngine(manifest, searchIndex, compactEdges, (shardName) => {
      return detailShardCache.get(shardName) ?? null;
    });
  })().catch((err) => {
    cachedPromise = null;
    throw err;
  });

  return cachedPromise;
}

/**
 * Lazily fetches a single entity-type detail shard (cached in memory)
 * so opening an entity drawer only downloads the shard it needs.
 */
export async function ensureKgDetailShard(shardName: string): Promise<KgDetailShard | null> {
  if (!/^[a-z_]+$/.test(shardName)) return null;
  const existing = detailShardCache.get(shardName);
  if (existing) return existing;
  const pending = detailShardInflight.get(shardName);
  if (pending) return pending;

  const root = `${basePath()}data/kg/details`;
  const req = fetch(`${root}/${shardName}.json`, { cache: 'default' })
    .then(async (res) => {
      if (!res.ok) return null;
      const data = (await res.json()) as KgDetailShard;
      detailShardCache.set(shardName, data);
      return data;
    })
    .catch(() => null)
    .finally(() => {
      detailShardInflight.delete(shardName);
    });

  detailShardInflight.set(shardName, req);
  return req;
}

export function sanitizeExternalUrl(raw: string | undefined | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export const ENTITY_TYPE_LABELS: Record<string, string> = {
  tactic: 'Tactic',
  technique: 'Technique',
  sub_technique: 'Sub-technique',
  mitigation: 'Mitigation',
  detection_strategy: 'Detection',
  group: 'Group',
  campaign: 'Campaign',
  malware: 'Malware',
  tool: 'Tool',
  cve: 'CVE',
  cwe: 'CWE',
  capec: 'CAPEC',
  vendor: 'Vendor',
  product: 'Product',
  advisory: 'Advisory',
  report: 'Report',
  case_study: 'Case Study',
  indicator: 'Indicator',
};

export const FILTERABLE_ENTITY_TYPES = [
  'cve',
  'technique',
  'sub_technique',
  'group',
  'malware',
  'tool',
  'campaign',
  'mitigation',
  'detection_strategy',
  'cwe',
  'capec',
  'vendor',
  'product',
  'case_study',
  'tactic',
] as const;
