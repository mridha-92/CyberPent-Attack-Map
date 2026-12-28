import fs from 'node:fs';
import path from 'node:path';
import { buildShardedStaticArtifacts } from '../src/lib/knowledgeGraphQuery.ts';
import { validateKnowledgeGraph } from '../src/lib/knowledgeGraphSchema.ts';
import type { KnowledgeGraphStore, PublicKnowledgeGraphSnapshot } from '../src/types/knowledgeGraph.ts';

const ROOT_DIR = process.cwd();
const ATTACK_PATH = path.resolve(ROOT_DIR, 'public/data/knowledge-graph-attack.json');
const VULN_PATH = path.resolve(ROOT_DIR, 'public/data/knowledge-graph-vulns.json');
const OUT_DIR = path.resolve(ROOT_DIR, 'public/data/kg');
const DETAILS_DIR = path.resolve(OUT_DIR, 'details');

function assertInsideRoot(targetPath: string) {
  const resolved = path.resolve(targetPath);
  if (!resolved.startsWith(ROOT_DIR + path.sep)) {
    throw new Error(`Refusing to write outside repo root: ${targetPath}`);
  }
}

function main() {
  if (!fs.existsSync(ATTACK_PATH) || !fs.existsSync(VULN_PATH)) {
    throw new Error('Stage 2/3 snapshots missing. Run build-attack-kg.ts and build-vuln-kg.ts first.');
  }

  const attackRaw = fs.readFileSync(ATTACK_PATH, 'utf8');
  const vulnRaw = fs.readFileSync(VULN_PATH, 'utf8');
  const rawCombinedBytes = Buffer.byteLength(attackRaw, 'utf8') + Buffer.byteLength(vulnRaw, 'utf8');

  const baseAttack = JSON.parse(attackRaw) as PublicKnowledgeGraphSnapshot;
  const vulnDelta = JSON.parse(vulnRaw) as PublicKnowledgeGraphSnapshot;

  // Re-verify relational integrity before publishing shards
  const mergedForCheck: KnowledgeGraphStore = {
    meta: vulnDelta.meta,
    relationship_types: baseAttack.relationship_types,
    entities: [...baseAttack.entities, ...vulnDelta.entities],
    aliases: [...baseAttack.aliases, ...vulnDelta.aliases],
    relationships: [...baseAttack.relationships, ...vulnDelta.relationships],
    evidence: [...baseAttack.evidence, ...vulnDelta.evidence],
    metric_history: [...baseAttack.metric_history, ...vulnDelta.metric_history],
    merge_candidates: [],
    raw_snapshots: [...baseAttack.raw_snapshots, ...vulnDelta.raw_snapshots],
    change_log: [],
  };

  const report = validateKnowledgeGraph(mergedForCheck);
  if (!report.valid) {
    console.error(`Combined validation failed (${report.errors.length} errors). Aborting shard build.`);
    report.errors.slice(0, 10).forEach((e) => console.error(`  [${e.code}] ${e.table}: ${e.message}`));
    process.exit(1);
  }

  console.log('Compiling compact sharded GitHub Pages knowledge graph artifacts...');
  const { manifest, searchIndex, compactEdges, detailShards } = buildShardedStaticArtifacts(
    baseAttack,
    vulnDelta,
    rawCombinedBytes
  );

  assertInsideRoot(OUT_DIR);
  assertInsideRoot(DETAILS_DIR);
  fs.mkdirSync(DETAILS_DIR, { recursive: true });

  // Remove stale shard files safely inside DETAILS_DIR
  for (const existing of fs.readdirSync(DETAILS_DIR)) {
    if (existing.endsWith('.json')) {
      const p = path.resolve(DETAILS_DIR, existing);
      assertInsideRoot(p);
      fs.unlinkSync(p);
    }
  }

  fs.writeFileSync(path.resolve(OUT_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8');
  fs.writeFileSync(path.resolve(OUT_DIR, 'search-index.json'), JSON.stringify(searchIndex), 'utf8');
  fs.writeFileSync(path.resolve(OUT_DIR, 'edges-compact.json'), JSON.stringify(compactEdges), 'utf8');

  for (const [shardName, shard] of detailShards.entries()) {
    const outPath = path.resolve(DETAILS_DIR, `${shardName}.json`);
    assertInsideRoot(outPath);
    fs.writeFileSync(outPath, JSON.stringify(shard), 'utf8');
  }

  const mb = (b: number) => (b / (1024 * 1024)).toFixed(2);
  console.log('=== Stage 4 Sharded Static Artifacts Summary ===');
  console.log(`Entities indexed: ${manifest.counts.entities}`);
  console.log(`Relationships compacted: ${manifest.counts.relationships}`);
  console.log(`Evidence rows dictionary-packed: ${manifest.counts.evidence}`);
  console.log(`Detail shards written: ${detailShards.size}`);
  console.log(`search-index.json: ${mb(manifest.sizes.search_index_bytes)} MB`);
  console.log(`edges-compact.json: ${mb(manifest.sizes.compact_edges_bytes)} MB`);
  console.log(`Total sharded size: ${mb(manifest.sizes.sharded_total_bytes)} MB (vs ${mb(rawCombinedBytes)} MB raw Stage 2+3)`);
}

main();
