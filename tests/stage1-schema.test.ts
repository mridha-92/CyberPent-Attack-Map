import assert from 'node:assert/strict';
import test from 'node:test';
import { STAGE1_SAMPLE_GRAPH } from '../src/data/stage1SampleGraph.ts';
import {
  buildPublicGraphSnapshot,
  normalizeAlias,
  sanitizeEvidenceUrl,
  validateKnowledgeGraph,
} from '../src/lib/knowledgeGraphSchema.ts';
import type { KnowledgeGraphStore } from '../src/types/knowledgeGraph.ts';

function cloneSample(): KnowledgeGraphStore {
  return JSON.parse(JSON.stringify(STAGE1_SAMPLE_GRAPH)) as KnowledgeGraphStore;
}

test('Stage 1 sample graph passes all relational and lifecycle invariants', () => {
  const report = validateKnowledgeGraph(STAGE1_SAMPLE_GRAPH);
  assert.equal(report.valid, true, JSON.stringify(report.errors));
  assert.equal(report.errors.length, 0);
  assert.equal(report.counts.entities, 12);
});

test('Rejects duplicate (namespace, external_id)', () => {
  const g = cloneSample();
  g.entities.push({ ...g.entities[0], id: 'ent-dup-key' });
  const report = validateKnowledgeGraph(g);
  assert.equal(report.valid, false);
  assert.ok(report.errors.some((e) => e.code === 'ENTITY_NAMESPACE_KEY_DUPLICATE'));
});

test('Rejects duplicate (source_id, target_id, type)', () => {
  const g = cloneSample();
  g.relationships.push({ ...g.relationships[0], id: 'rel-dup-tuple' });
  const report = validateKnowledgeGraph(g);
  assert.equal(report.valid, false);
  assert.ok(report.errors.some((e) => e.code === 'REL_UNIQUE_VIOLATION'));
});

test('Enforces allowed source_type and target_type rules from relationship_types', () => {
  const g = cloneSample();
  g.relationships.push({
    id: 'rel-bad-types',
    source_id: 'ent-cve-2021-44228',
    target_id: 'ent-vendor-apache',
    type: 'mitigates', // disallowed: mitigation -> technique/sub_technique only
    review_status: 'pending',
    created_at: '2026-12-26T17:30:00.000Z',
    updated_at: '2026-12-26T17:30:00.000Z',
  });
  const report = validateKnowledgeGraph(g);
  assert.equal(report.valid, false);
  assert.ok(report.errors.some((e) => e.code === 'REL_SOURCE_TYPE_DISALLOWED'));
  assert.ok(report.errors.some((e) => e.code === 'REL_TARGET_TYPE_DISALLOWED'));
});

test('Blocks direct group/campaign -> CVE exploitation edges backed only by inferred evidence', () => {
  const g = cloneSample();
  g.relationships.push({
    id: 'rel-bad-inferred-cve',
    source_id: 'ent-camp-c0022',
    target_id: 'ent-cve-2021-44228',
    type: 'exploits',
    review_status: 'pending',
    created_at: '2026-12-26T17:30:00.000Z',
    updated_at: '2026-12-26T17:30:00.000Z',
  });
  g.evidence.push({
    id: 'ev-inferred-bad',
    relationship_id: 'rel-bad-inferred-cve',
    method: 'inferred',
    source: 'Heuristic',
    url: 'https://attack.mitre.org/',
    excerpt: 'Shared technique only.',
    source_version: 'test',
    published_at: null,
    retrieved_at: '2026-12-26T17:30:00.000Z',
  });
  const report = validateKnowledgeGraph(g);
  assert.equal(report.valid, false);
  assert.ok(report.errors.some((e) => e.code === 'REL_UNSUPPORTED_GROUP_CVE_LINK'));
});

test('Allows one alias string to resolve to multiple distinct entities without merging', () => {
  const g = cloneSample();
  g.aliases.push({
    id: 'al-shared-1',
    entity_id: 'ent-camp-c0022',
    alias: 'Dream Job',
    normalized_alias: normalizeAlias('Dream Job'),
    source: 'vendor-a',
    created_at: '2026-12-26T17:30:00.000Z',
  });
  g.aliases.push({
    id: 'al-shared-2',
    entity_id: 'ent-tech-t1190',
    alias: 'dream  job',
    normalized_alias: normalizeAlias('dream  job'),
    source: 'vendor-b',
    created_at: '2026-12-26T17:30:00.000Z',
  });
  const report = validateKnowledgeGraph(g);
  assert.equal(report.valid, true, JSON.stringify(report.errors));
  const matches = g.aliases.filter((a) => a.normalized_alias === normalizeAlias('Dream Job'));
  assert.equal(matches.length, 2);
});

test('Rejects dangling foreign keys and unsafe evidence URL schemes', () => {
  assert.equal(sanitizeEvidenceUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeEvidenceUrl('data:text/html,hi'), null);
  assert.equal(sanitizeEvidenceUrl('https://attack.mitre.org/'), 'https://attack.mitre.org/');

  const g = cloneSample();
  g.aliases.push({
    id: 'al-orphan',
    entity_id: 'ent-does-not-exist',
    alias: 'Ghost',
    normalized_alias: 'ghost',
    source: 'test',
    created_at: '2026-12-26T17:30:00.000Z',
  });
  g.evidence[0].url = 'javascript:alert(1)';
  const report = validateKnowledgeGraph(g);
  assert.equal(report.valid, false);
  assert.ok(report.errors.some((e) => e.code === 'ALIAS_FK_MISSING'));
  assert.ok(report.errors.some((e) => e.code === 'EVIDENCE_URL_UNSAFE'));
});

test('Public snapshot projection strips restricted items, private_notes, pending/rejected edges, and merge_candidates', () => {
  const g = cloneSample();
  g.relationships.push({
    id: 'rel-pending',
    source_id: 'ent-camp-c0022',
    target_id: 'ent-tech-t1190',
    type: 'uses',
    review_status: 'pending',
    private_notes: 'Unverified analyst draft',
    created_at: '2026-12-26T17:30:00.000Z',
    updated_at: '2026-12-26T17:30:00.000Z',
  });
  g.evidence.push({
    id: 'ev-pending',
    relationship_id: 'rel-pending',
    method: 'analyst',
    source: 'Internal',
    url: 'https://attack.mitre.org/',
    excerpt: 'Draft',
    source_version: 'draft',
    published_at: null,
    retrieved_at: '2026-12-26T17:30:00.000Z',
  });
  g.merge_candidates.push({
    id: 'mc-1',
    entity_a_id: 'ent-tech-t1143-rev',
    entity_b_id: 'ent-sub-t1564-003',
    reason: 'Exact name match',
    similarity_score: 1.0,
    status: 'pending',
    created_at: '2026-12-26T17:30:00.000Z',
  });

  const pub = buildPublicGraphSnapshot(g);
  assert.ok(!pub.entities.some((e) => e.id === 'ent-indicator-schema-demo'));
  assert.ok(!pub.relationships.some((r) => r.id === 'rel-pending'));
  assert.ok(!pub.evidence.some((ev) => ev.id === 'ev-pending'));
  assert.equal('merge_candidates' in pub, false);
  assert.equal(pub.entities.every((e) => !('private_notes' in e)), true);
});
