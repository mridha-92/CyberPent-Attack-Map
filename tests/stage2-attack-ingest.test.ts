import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { validateKnowledgeGraph } from '../src/lib/knowledgeGraphSchema.ts';
import type {
  KnowledgeGraphStore,
  MergeCandidateRecord,
  PublicKnowledgeGraphSnapshot,
} from '../src/types/knowledgeGraph.ts';

const PUBLIC_PATH = path.resolve(process.cwd(), 'public/data/knowledge-graph-attack.json');
const MERGE_PATH = path.resolve(process.cwd(), 'data/curation/attack-merge-candidates.json');
const RAW_META_PATH = path.resolve(process.cwd(), 'data/curation/raw-snapshots-attack.json');

const pub = JSON.parse(fs.readFileSync(PUBLIC_PATH, 'utf8')) as PublicKnowledgeGraphSnapshot;
const mergeQueue = JSON.parse(fs.readFileSync(MERGE_PATH, 'utf8')) as MergeCandidateRecord[];
const rawMeta = JSON.parse(fs.readFileSync(RAW_META_PATH, 'utf8')) as KnowledgeGraphStore['raw_snapshots'];

test('Stage 2 public ATT&CK graph passes full relational validation', () => {
  const fullView: KnowledgeGraphStore = {
    ...pub,
    merge_candidates: [],
    change_log: [],
  };
  const report = validateKnowledgeGraph(fullView);
  assert.equal(report.valid, true, JSON.stringify(report.errors.slice(0, 5)));
});

test('Enterprise active counts match official ATT&CK v20.2 parity', () => {
  const isEntActive = (type: string) =>
    pub.entities.filter(
      (e) =>
        e.type === type &&
        e.status === 'active' &&
        Array.isArray(e.attributes.domains) &&
        (e.attributes.domains as string[]).includes('enterprise')
    ).length;

  assert.equal(isEntActive('tactic'), 15);
  assert.equal(isEntActive('technique'), 227);
  assert.equal(isEntActive('sub_technique'), 479);
  assert.equal(isEntActive('mitigation'), 44);
  assert.equal(isEntActive('group'), 180);
  assert.ok(isEntActive('detection_strategy') > 650, 'Should include v20 detection strategies');
  assert.ok(isEntActive('campaign') >= 50, 'Should include campaigns');

  // Verify Stealth & Defense Impairment exist
  const stealth = pub.entities.find((e) => e.type === 'tactic' && e.external_id === 'TA0005');
  const impairment = pub.entities.find((e) => e.type === 'tactic' && e.external_id === 'TA0112');
  assert.equal(stealth?.name, 'Stealth');
  assert.equal(impairment?.name, 'Defense Impairment');
});

test('Preserves revoked and deprecated entities and links replacements', () => {
  const revoked = pub.entities.filter((e) => e.status === 'revoked');
  const deprecated = pub.entities.filter((e) => e.status === 'deprecated');
  assert.ok(revoked.length > 50, 'Should retain revoked ATT&CK records');
  assert.ok(deprecated.length > 50, 'Should retain deprecated ATT&CK records');

  const t1143 = pub.entities.find((e) => e.type === 'technique' && e.external_id === 'T1143');
  const t1564003 = pub.entities.find((e) => e.type === 'sub_technique' && e.external_id === 'T1564.003');
  assert.equal(t1143?.status, 'revoked');
  assert.equal(t1564003?.status, 'active');
  const replacedEdge = pub.relationships.find(
    (r) => r.source_id === t1143?.id && r.target_id === t1564003?.id && r.type === 'replaced_by'
  );
  assert.ok(replacedEdge, 'T1143 must link to T1564.003 via replaced_by');
});

test('Keeps colliding official aliases separate and queues merge candidates for review', () => {
  const uacAliases = pub.aliases.filter((a) => a.normalized_alias === 'uac-0056');
  const uniqueEntities = new Set(uacAliases.map((a) => a.entity_id));
  assert.ok(uniqueEntities.size >= 2, 'uac-0056 should map to multiple distinct groups without merging');

  assert.ok(mergeQueue.length >= 2, 'Merge candidates should contain colliding aliases');
  assert.ok(
    mergeQueue.some((mc) => mc.reason.toLowerCase().includes('uac-0056')),
    'uac-0056 collision must be queued for review'
  );
});

test('Public snapshot excludes merge_candidates, change_log, private_notes, and raw checksums are recorded', () => {
  assert.equal('merge_candidates' in pub, false);
  assert.equal('change_log' in pub, false);
  assert.equal(pub.entities.every((e) => !('private_notes' in e)), true);
  assert.equal(rawMeta.length, 3);
  assert.ok(rawMeta.every((r) => /^[a-f0-9]{64}$/.test(r.sha256)));
});
