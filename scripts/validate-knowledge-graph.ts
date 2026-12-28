import fs from 'node:fs';
import path from 'node:path';
import { STAGE1_SAMPLE_GRAPH } from '../src/data/stage1SampleGraph.ts';
import { buildPublicGraphSnapshot, validateKnowledgeGraph } from '../src/lib/knowledgeGraphSchema.ts';
import type { KnowledgeGraphStore } from '../src/types/knowledgeGraph.ts';

const ROOT_DIR = process.cwd();
const argPath = process.argv[2];

let store: KnowledgeGraphStore;
let sourceLabel: string;

if (argPath) {
  const resolved = path.resolve(ROOT_DIR, argPath);
  if (!resolved.startsWith(ROOT_DIR + path.sep)) {
    console.error('Refusing to read path outside repository root.');
    process.exit(1);
  }
  store = JSON.parse(fs.readFileSync(resolved, 'utf8')) as KnowledgeGraphStore;
  sourceLabel = path.relative(ROOT_DIR, resolved);
} else {
  store = STAGE1_SAMPLE_GRAPH;
  sourceLabel = 'src/data/stage1SampleGraph.ts (Stage 1 fixture)';
}

const report = validateKnowledgeGraph(store);
const publicSnap = buildPublicGraphSnapshot(store);

console.log(`Validated: ${sourceLabel}`);
console.log(
  `Counts -> entities: ${report.counts.entities}, aliases: ${report.counts.aliases}, relationship_types: ${report.counts.relationship_types}, relationships: ${report.counts.relationships}, evidence: ${report.counts.evidence}, metric_history: ${report.counts.metric_history}`
);
console.log(
  `Public snapshot -> entities: ${publicSnap.entities.length} (restricted stripped), relationships: ${publicSnap.relationships.length}, evidence: ${publicSnap.evidence.length}`
);

if (report.warnings.length > 0) {
  console.warn(`Warnings (${report.warnings.length}):`);
  report.warnings.forEach((w) => console.warn(`  [${w.code}] ${w.table}: ${w.message}`));
}

if (!report.valid) {
  console.error(`Errors (${report.errors.length}):`);
  report.errors.forEach((e) => console.error(`  [${e.code}] ${e.table}: ${e.message}`));
  process.exit(1);
}

console.log('Stage 1 schema validation PASSED.');
