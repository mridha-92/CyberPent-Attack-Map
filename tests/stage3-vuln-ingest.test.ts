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

const ATTACK_PATH = path.resolve(process.cwd(), 'public/data/knowledge-graph-attack.json');
const VULN_PATH = path.resolve(process.cwd(), 'public/data/knowledge-graph-vulns.json');
const MERGE_PATH = path.resolve(process.cwd(), 'data/curation/vuln-merge-candidates.json');
const RAW_PATH = path.resolve(process.cwd(), 'data/curation/raw-snapshots-vulns.json');

const base = JSON.parse(fs.readFileSync(ATTACK_PATH, 'utf8')) as PublicKnowledgeGraphSnapshot;
const vuln = JSON.parse(fs.readFileSync(VULN_PATH, 'utf8')) as PublicKnowledgeGraphSnapshot;
const mergeQueue = JSON.parse(fs.readFileSync(MERGE_PATH, 'utf8')) as MergeCandidateRecord[];
const rawMeta = JSON.parse(fs.readFileSync(RAW_PATH, 'utf8')) as KnowledgeGraphStore['raw_snapshots'];

const merged: KnowledgeGraphStore = {
  meta: vuln.meta,
  relationship_types: base.relationship_types,
  entities: [...base.entities, ...vuln.entities],
  aliases: [...base.aliases, ...vuln.aliases],
  relationships: [...base.relationships, ...vuln.relationships],
  evidence: [...base.evidence, ...vuln.evidence],
  metric_history: [...base.metric_history, ...vuln.metric_history],
  merge_candidates: [],
  raw_snapshots: [...base.raw_snapshots, ...vuln.raw_snapshots],
  change_log: [],
};

test('Combined Stage 2 + Stage 3 knowledge graph passes full relational validation', () => {
  const report = validateKnowledgeGraph(merged);
  assert.equal(report.valid, true, JSON.stringify(report.errors.slice(0, 5)));
});

test('Log4Shell alias resolves CVE-2021-44228 with CWE-502, vendor/product, KEV and EPSS history', () => {
  const log4Aliases = vuln.aliases.filter((a) => a.normalized_alias === 'log4shell');
  assert.ok(log4Aliases.length >= 1, 'Log4Shell alias must exist');
  const cve = vuln.entities.find((e) => e.id === log4Aliases[0].entity_id);
  assert.equal(cve?.external_id, 'CVE-2021-44228');

  const cwe502 = vuln.entities.find((e) => e.type === 'cwe' && e.external_id === 'CWE-502');
  assert.ok(cwe502 && cwe502.name.toLowerCase().includes('deserialization'));
  assert.ok(
    vuln.relationships.some((r) => r.source_id === cve?.id && r.target_id === cwe502?.id && r.type === 'has_weakness')
  );

  const metrics = vuln.metric_history.filter((m) => m.entity_id === cve?.id).map((m) => m.metric);
  assert.ok(metrics.includes('kev_listed'));
  assert.ok(metrics.includes('epss_score'));
});

test('Includes real CWE -> CAPEC -> ATT&CK technique multi-hop chains and CTID CVE -> technique links', () => {
  const cweToCapec = vuln.relationships.filter((r) => r.type === 'maps_to_pattern' && r.source_id.includes('mitre-cwe'));
  const capecToTech = vuln.relationships.filter((r) => r.type === 'maps_to_pattern' && r.source_id.includes('mitre-capec'));
  assert.ok(cweToCapec.length > 50, 'Should include real CWE -> CAPEC mappings');
  assert.ok(capecToTech.length > 50, 'Should include real CAPEC -> ATT&CK mappings');

  const ctidExploits = vuln.relationships.filter((r) => r.type === 'exploits');
  assert.ok(ctidExploits.length > 20, 'Should include real CTID attack_to_cve mappings');
});

test('Never fabricates group/campaign -> CVE edges and ingests zero indicators yet', () => {
  const entityTypeMap = new Map(merged.entities.map((e) => [e.id, e.type]));
  const fabricated = merged.relationships.filter(
    (r) =>
      r.type === 'exploits' &&
      (entityTypeMap.get(r.source_id) === 'group' || entityTypeMap.get(r.source_id) === 'campaign') &&
      entityTypeMap.get(r.target_id) === 'cve'
  );
  assert.equal(fabricated.length, 0);
  assert.equal(vuln.entities.filter((e) => e.type === 'indicator').length, 0);
});

test('Includes cited starter case studies, preserves public stripping, and records source licenses/checksums', () => {
  const studies = vuln.entities.filter((e) => e.type === 'case_study');
  assert.equal(studies.length, 3);
  assert.equal('merge_candidates' in vuln, false);
  assert.equal('change_log' in vuln, false);
  assert.equal(vuln.entities.every((e) => !('private_notes' in e)), true);
  assert.equal(rawMeta.length, 6);
  assert.ok(rawMeta.every((r) => /^[a-f0-9]{64}$/.test(r.sha256) && r.license.length > 0));
  assert.ok(Array.isArray(mergeQueue));
});
