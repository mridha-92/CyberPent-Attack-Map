import fs from 'node:fs';
import path from 'node:path';
import {
  ATTACK_OFFICIAL_SITE_URL,
  ATTACK_STIX_INDEX_URL,
  extractAttackOrgVersion,
  resolveDomainUrlsFromIndex,
  type StixBundle,
  type StixIndexJson,
} from '../src/lib/attackStixNormalizer.ts';
import { buildAttackKnowledgeGraph, type DomainBundleInput } from '../src/lib/knowledgeGraphAttackIngest.ts';
import { buildPublicGraphSnapshot, validateKnowledgeGraph } from '../src/lib/knowledgeGraphSchema.ts';
import { ALLOWED_SYNC_HOSTS } from '../src/lib/mitreCrosswalk.ts';
import type { MapDomain } from '../src/types/attackMap.ts';

const ROOT_DIR = process.cwd();
const PUBLIC_OUT = path.resolve(ROOT_DIR, 'public/data/knowledge-graph-attack.json');
const MERGE_QUEUE_OUT = path.resolve(ROOT_DIR, 'data/curation/attack-merge-candidates.json');
const RAW_META_OUT = path.resolve(ROOT_DIR, 'data/curation/raw-snapshots-attack.json');
const MAX_BYTES = 60 * 1024 * 1024;

function assertAllowed(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_SYNC_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Disallowed upstream URL: ${rawUrl}`);
  }
  return parsed.toString();
}

function assertInsideRoot(targetPath: string) {
  if (!path.resolve(targetPath).startsWith(ROOT_DIR + path.sep)) {
    throw new Error(`Refusing to write outside repo root: ${targetPath}`);
  }
}

async function fetchText(url: string, maxBytes = MAX_BYTES): Promise<string> {
  const res = await fetch(assertAllowed(url), {
    redirect: 'error',
    headers: { 'User-Agent': 'CyberPent-Attack-Map-KG/2.0' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`Payload exceeded ${maxBytes} bytes: ${url}`);
  }
  return text;
}

async function main() {
  console.log('Resolving official MITRE ATT&CK STIX index and attack.mitre.org version...');
  const [indexText, siteHtml] = await Promise.all([
    fetchText(ATTACK_STIX_INDEX_URL, 2 * 1024 * 1024),
    fetchText(ATTACK_OFFICIAL_SITE_URL, 3 * 1024 * 1024).catch(() => ''),
  ]);
  const stixIndex = JSON.parse(indexText) as StixIndexJson;
  const officialSiteVersion = siteHtml ? extractAttackOrgVersion(siteHtml) : undefined;
  const resolved = resolveDomainUrlsFromIndex(stixIndex);

  const domains: MapDomain[] = ['enterprise', 'mobile', 'ics'];
  const inputs: DomainBundleInput[] = [];

  for (const domain of domains) {
    const target = resolved[domain];
    console.log(`Downloading ${domain} (${target.version ?? 'latest'}) from ${target.url}...`);
    const rawText = await fetchText(target.url);
    const bundle = JSON.parse(rawText) as StixBundle;
    inputs.push({ domain, url: target.url, rawText, bundle, versionHint: target.version });
  }

  console.log('Building normalized knowledge graph store...');
  const store = buildAttackKnowledgeGraph(inputs, { officialSiteVersion });

  console.log('Validating relational invariants...');
  const report = validateKnowledgeGraph(store);
  if (!report.valid) {
    console.error(`Validation FAILED with ${report.errors.length} errors. Leaving previous files untouched.`);
    report.errors.slice(0, 15).forEach((e) => console.error(`  [${e.code}] ${e.table}: ${e.message}`));
    process.exit(1);
  }

  // Strip restricted/private/unreviewed/merge_candidates before writing public JSON
  const publicSnap = buildPublicGraphSnapshot(store);

  [PUBLIC_OUT, MERGE_QUEUE_OUT, RAW_META_OUT].forEach((p) => {
    assertInsideRoot(p);
    fs.mkdirSync(path.dirname(p), { recursive: true });
  });

  const publicJson = JSON.stringify(publicSnap);
  fs.writeFileSync(PUBLIC_OUT, publicJson, 'utf8');
  fs.writeFileSync(MERGE_QUEUE_OUT, JSON.stringify(store.merge_candidates, null, 2), 'utf8');
  fs.writeFileSync(RAW_META_OUT, JSON.stringify(store.raw_snapshots, null, 2), 'utf8');

  const activeEnt = store.entities.filter((e) => e.status === 'active');
  const revokedEnt = store.entities.filter((e) => e.status === 'revoked');
  const deprecatedEnt = store.entities.filter((e) => e.status === 'deprecated');

  console.log('=== Stage 2 ATT&CK Ingestion Summary ===');
  console.log(`Official site version: ${officialSiteVersion ?? 'unavailable'}`);
  console.log(`Entities: ${store.entities.length} total (${activeEnt.length} active, ${revokedEnt.length} revoked, ${deprecatedEnt.length} deprecated)`);
  console.log(`Aliases: ${store.aliases.length}`);
  console.log(`Relationships: ${store.relationships.length} (all official/approved)`);
  console.log(`Evidence: ${store.evidence.length}`);
  console.log(`Metric history rows: ${store.metric_history.length}`);
  console.log(`Merge candidates queued for review: ${store.merge_candidates.length}`);
  console.log(`Validation warnings (e.g. revoked without replacement): ${report.warnings.length}`);
  console.log(`Wrote ${path.relative(ROOT_DIR, PUBLIC_OUT)} (${(publicJson.length / (1024 * 1024)).toFixed(2)} MB)`);
  console.log(`Wrote ${path.relative(ROOT_DIR, MERGE_QUEUE_OUT)}`);
  console.log(`Wrote ${path.relative(ROOT_DIR, RAW_META_OUT)}`);
}

main().catch((err) => {
  console.error('Stage 2 ingestion failed:', err);
  process.exit(1);
});
