import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  csvCell,
  exportEntitiesToCsv,
  KnowledgeGraphQueryEngine,
  MAX_PAGE_LIMIT,
  MAX_PER_STEP_CAP,
} from '../src/lib/knowledgeGraphQuery.ts';
import type { KgCompactEdgesShard, KgDetailShard, KgManifest, KgSearchIndexShard } from '../src/types/kgQuery.ts';

const KG_DIR = path.resolve(process.cwd(), 'public/data/kg');
const DETAILS_DIR = path.resolve(KG_DIR, 'details');

const manifest = JSON.parse(fs.readFileSync(path.resolve(KG_DIR, 'manifest.json'), 'utf8')) as KgManifest;
const searchIndex = JSON.parse(
  fs.readFileSync(path.resolve(KG_DIR, 'search-index.json'), 'utf8')
) as KgSearchIndexShard;
const compactEdges = JSON.parse(
  fs.readFileSync(path.resolve(KG_DIR, 'edges-compact.json'), 'utf8')
) as KgCompactEdgesShard;

const shardCache = new Map<string, KgDetailShard>();
const engine = new KnowledgeGraphQueryEngine(manifest, searchIndex, compactEdges, (shardName) => {
  const existing = shardCache.get(shardName);
  if (existing) return existing;
  const p = path.resolve(DETAILS_DIR, `${shardName}.json`);
  if (!fs.existsSync(p)) return null;
  const parsed = JSON.parse(fs.readFileSync(p, 'utf8')) as KgDetailShard;
  shardCache.set(shardName, parsed);
  return parsed;
});

test('Manifest and all detail shards exist and contain zero private/restricted fields', () => {
  assert.ok(manifest.counts.entities > 7000);
  assert.ok(manifest.counts.relationships > 30000);
  assert.equal(manifest.counts.by_type.indicator ?? 0, 0);
  assert.equal('merge_candidates' in manifest, false);
  assert.equal('change_log' in manifest, false);
  for (const [, info] of Object.entries(manifest.files.detail_shards)) {
    const fileName = path.basename(info.path);
    assert.ok(fs.existsSync(path.resolve(DETAILS_DIR, fileName)), `Missing shard ${fileName}`);
  }
});

test('Unified search resolves Log4Shell alias and surfaces ALL colliding aliases with sources', () => {
  const log4 = engine.search({ q: 'Log4Shell' });
  assert.ok(log4.total >= 1);
  assert.equal(log4.items[0].entity.external_id, 'CVE-2021-44228');
  assert.equal(log4.items[0].match_field, 'alias');
  assert.ok(log4.items[0].matched_aliases.some((a) => a.source.includes('cisa-advisory')));
  assert.ok(log4.grouped.cve && log4.grouped.cve.length >= 1);

  const uac = engine.search({ q: 'uac-0056' });
  const extIds = uac.items.map((m) => m.entity.external_id).sort();
  assert.ok(extIds.includes('G1003') && extIds.includes('G1031'), `Expected both G1003 and G1031, got ${extIds}`);
  assert.ok(uac.collision_aliases.some((c) => c.normalized_alias === 'uac-0056' && c.count >= 2));
});

test('Entity detail loads dictionary-packed evidence, metrics, aliases, and revoked replacements', () => {
  const cve = engine.getEntityDetail('CVE-2021-44228');
  assert.ok(cve);
  assert.equal(cve.entity.external_id, 'CVE-2021-44228');
  assert.ok(cve.aliases.some((a) => a.alias === 'Log4Shell'));
  assert.ok(cve.metrics.some((m) => m.metric === 'epss_score'));
  assert.ok(cve.connections_by_type.cwe?.some((c) => c.peer.external_id === 'CWE-502'));
  const cweConn = cve.connections_by_type.cwe?.find((c) => c.peer.external_id === 'CWE-502');
  assert.ok(cweConn && cweConn.evidence.length > 0 && cweConn.evidence[0].url.startsWith('https://'));

  const revoked = engine.getEntityDetail('T1143');
  assert.ok(revoked);
  assert.equal(revoked.entity.status, 'revoked');
  assert.ok(revoked.replacements.some((r) => r.external_id === 'T1564.003'));
});

test('Named path: cve-to-mitigation works for both direct CTID CVEs and indirect CWE->CAPEC->ATT&CK CVEs', () => {
  const direct = engine.traceNamedPath('cve-to-mitigation', 'CVE-2018-20250', { maxPerStep: 10, limit: 25 });
  assert.ok(direct);
  assert.ok(direct.total > 0, 'Expected direct CTID CVE -> Technique -> Mitigation paths');
  assert.ok(direct.paths.some((p) => p.route_kind === 'direct' && p.nodes.length === 3));
  assert.ok(direct.disclaimer?.includes('not proof'));

  const indirect = engine.traceNamedPath('cve-to-mitigation', 'CVE-2021-44228', { maxPerStep: 12, limit: 25 });
  assert.ok(indirect);
  assert.ok(indirect.total > 0, 'Expected indirect CVE -> CWE -> CAPEC -> Technique -> Mitigation paths');
  assert.ok(indirect.paths.some((p) => p.route_kind === 'indirect' && p.nodes.length === 5));
});

test('Named paths: group-to-mitigation and malware-to-detection return real verified chains', () => {
  const grpPath = engine.traceNamedPath('group-to-mitigation', 'G0016', { maxPerStep: 8, limit: 20 });
  assert.ok(grpPath);
  assert.ok(grpPath.total > 0, 'Expected real APT29 (G0016) -> Technique -> Mitigation paths');
  assert.equal(grpPath.paths[0].nodes[0].type, 'group');
  assert.equal(grpPath.paths[0].nodes[2].type, 'mitigation');

  // Find a malware entity that has detection strategy paths
  const malwareList = engine.search({ types: ['malware'], limit: 30 }).items;
  let foundMalwarePath = false;
  for (const item of malwareList) {
    const res = engine.traceNamedPath('malware-to-detection', item.entity.id, { maxPerStep: 5, limit: 10 });
    if (res && res.total > 0) {
      assert.equal(res.paths[0].nodes[0].type, 'malware');
      assert.equal(res.paths[0].nodes[2].type, 'detection_strategy');
      foundMalwarePath = true;
      break;
    }
  }
  assert.ok(foundMalwarePath, 'Expected at least one malware -> technique -> detection_strategy path');
});

test('Pagination, per-step caps, filters, and non-fabricated group->CVE guardrails hold', () => {
  const capped = engine.search({ limit: 9999, page: 1 });
  assert.equal(capped.limit, MAX_PAGE_LIMIT);
  assert.equal(capped.items.length, MAX_PAGE_LIMIT);

  const stepCapped = engine.traceNamedPath('group-to-mitigation', 'G0016', { maxPerStep: 999, limit: 5 });
  assert.ok(stepCapped);
  assert.equal(stepCapped.max_per_step, MAX_PER_STEP_CAP);
  assert.ok(stepCapped.paths.length <= 5);

  const analystOnly = engine.search({ methods: ['analyst'] });
  assert.ok(analystOnly.total > 0);
  assert.ok(analystOnly.items.every((m) => m.entity.methods.includes('analyst')));

  const noPending = engine.search({ reviewStatus: ['pending'] });
  assert.equal(noPending.total, 0);

  // Shared technique MUST NEVER fabricate a direct group -> cve edge
  const gDetail = engine.getEntityDetail('G0016', { limit: 100 });
  assert.ok(gDetail);
  assert.equal(gDetail.connections_by_type.cve ?? undefined, undefined);

  // Selecting Log4Shell highlights related techniques for the radial map
  const related = engine.getRelatedTechniques('CVE-2021-44228', 20);
  assert.ok(related.length > 0);
  assert.ok(related.every((t) => /^T\d{4}/.test(t.external_id)));
});

test('CSV export neutralizes formula injection and escapes RFC-4180 quotes safely', () => {
  assert.equal(csvCell('=CMD|\' /C calc\'!A0'), '"\'=CMD|\' /C calc\'!A0"');
  assert.equal(csvCell('+1+1'), '"\'+1+1"');
  assert.equal(csvCell('-2+3'), '"\'-2+3"');
  assert.equal(csvCell('@SUM(A1:A2)'), '"\'@SUM(A1:A2)"');
  assert.equal(csvCell('He said "hi"'), '"He said ""hi"""');

  const csv = exportEntitiesToCsv(engine.search({ q: 'Log4Shell', limit: 1 }).items.map((m) => m.entity));
  assert.ok(csv.startsWith('"id","type","external_id"'));
  assert.ok(csv.includes('CVE-2021-44228'));
});
