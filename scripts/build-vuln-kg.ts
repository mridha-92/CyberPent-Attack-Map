import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { buildPublicGraphSnapshot, validateKnowledgeGraph } from '../src/lib/knowledgeGraphSchema.ts';
import {
  buildVulnKnowledgeGraph,
  parseCtidAttackToCveCsv,
  type CapecStixObject,
  type CisaKevCatalog,
  type CveAwgRecord,
  type CweApiWeakness,
  type EpssApiRow,
} from '../src/lib/knowledgeGraphVulnIngest.ts';
import { ALLOWED_SYNC_HOSTS } from '../src/lib/mitreCrosswalk.ts';
import type { PublicKnowledgeGraphSnapshot, RawSnapshotMeta } from '../src/types/knowledgeGraph.ts';

const ROOT_DIR = process.cwd();
const ATTACK_GRAPH_PATH = path.resolve(ROOT_DIR, 'public/data/knowledge-graph-attack.json');
const PUBLIC_OUT = path.resolve(ROOT_DIR, 'public/data/knowledge-graph-vulns.json');
const MERGE_QUEUE_OUT = path.resolve(ROOT_DIR, 'data/curation/vuln-merge-candidates.json');
const RAW_META_OUT = path.resolve(ROOT_DIR, 'data/curation/raw-snapshots-vulns.json');

const CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const CAPEC_STIX_URL = 'https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json';
const CTID_ATTACK_TO_CVE_URL =
  'https://raw.githubusercontent.com/center-for-threat-informed-defense/attack_to_cve/master/Att%26ckToCveMappings.csv';

const PRIORITY_CVES = ['CVE-2021-44228', 'CVE-2023-4966', 'CVE-2023-34362', 'CVE-2024-3400'];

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

async function fetchText(url: string, maxBytes = 25 * 1024 * 1024): Promise<string> {
  const res = await fetch(assertAllowed(url), {
    redirect: 'error',
    headers: { 'User-Agent': 'CyberPent-Attack-Map-KG/3.0' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`);
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`Payload exceeded max bytes for ${url}`);
  }
  return text;
}

function makeRawMeta(
  sourceId: string,
  sourceName: string,
  url: string,
  format: string,
  license: string,
  version: string,
  rawText: string,
  retrievedAt: string
): RawSnapshotMeta {
  return {
    source_id: sourceId,
    source_name: sourceName,
    url,
    format,
    license,
    version,
    sha256: createHash('sha256').update(rawText).digest('hex'),
    byte_length: Buffer.byteLength(rawText, 'utf8'),
    retrieved_at: retrievedAt,
    status: 'ok',
  };
}

async function fetchEpssBatched(cveIds: string[]): Promise<{ rows: EpssApiRow[]; totalBytes: number }> {
  const rows: EpssApiRow[] = [];
  let totalBytes = 0;
  const chunkSize = 100;
  for (let i = 0; i < cveIds.length; i += chunkSize) {
    const chunk = cveIds.slice(i, i + chunkSize);
    const url = `https://api.first.org/data/v1/epss?cve=${chunk.join(',')}`;
    try {
      const txt = await fetchText(url, 2 * 1024 * 1024);
      totalBytes += Buffer.byteLength(txt, 'utf8');
      const parsed = JSON.parse(txt) as { data?: EpssApiRow[] };
      if (Array.isArray(parsed.data)) rows.push(...parsed.data);
    } catch (err) {
      console.warn(`EPSS batch ${i}-${i + chunk.length} skipped:`, (err as Error).message);
    }
  }
  return { rows, totalBytes };
}

async function fetchCweBatched(cweNums: string[]): Promise<Map<string, CweApiWeakness>> {
  const out = new Map<string, CweApiWeakness>();
  const weaknessIds: string[] = [];
  const categoryIds: string[] = [];

  for (let i = 0; i < cweNums.length; i += 50) {
    const chunk = cweNums.slice(i, i + 50);
    try {
      const txt = await fetchText(`https://cwe-api.mitre.org/api/v1/cwe/${chunk.join(',')}`, 2 * 1024 * 1024);
      const typed = JSON.parse(txt) as Array<{ Type?: string; ID?: string }>;
      for (const item of typed) {
        if (!item?.ID) continue;
        if ((item.Type ?? '').includes('weakness')) weaknessIds.push(String(item.ID));
        else if (item.Type === 'category') categoryIds.push(String(item.ID));
      }
    } catch (err) {
      console.warn(`CWE classify batch ${i}-${i + chunk.length} skipped:`, (err as Error).message);
    }
  }

  for (let i = 0; i < weaknessIds.length; i += 40) {
    const chunk = weaknessIds.slice(i, i + 40);
    try {
      const txt = await fetchText(`https://cwe-api.mitre.org/api/v1/cwe/weakness/${chunk.join(',')}`, 5 * 1024 * 1024);
      const parsed = JSON.parse(txt) as { Weaknesses?: CweApiWeakness[] };
      for (const w of parsed.Weaknesses ?? []) {
        if (w?.ID) out.set(String(w.ID), w);
      }
    } catch (err) {
      console.warn(`CWE weakness batch ${i}-${i + chunk.length} skipped:`, (err as Error).message);
    }
  }

  for (let i = 0; i < categoryIds.length; i += 40) {
    const chunk = categoryIds.slice(i, i + 40);
    try {
      const txt = await fetchText(`https://cwe-api.mitre.org/api/v1/cwe/category/${chunk.join(',')}`, 3 * 1024 * 1024);
      const parsed = JSON.parse(txt) as {
        Categories?: Array<{ ID: string; Name: string; Status?: string; Summary?: string }>;
      };
      for (const c of parsed.Categories ?? []) {
        if (c?.ID) {
          out.set(String(c.ID), {
            ID: String(c.ID),
            Name: c.Name,
            Abstraction: 'Category',
            Status: c.Status,
            Description: c.Summary,
          });
        }
      }
    } catch (err) {
      console.warn(`CWE category batch ${i}-${i + chunk.length} skipped:`, (err as Error).message);
    }
  }

  return out;
}

async function fetchCveDetailsSample(cveIds: string[]): Promise<Map<string, CveAwgRecord>> {
  const out = new Map<string, CveAwgRecord>();
  await Promise.all(
    cveIds.map(async (id) => {
      try {
        const txt = await fetchText(`https://cveawg.mitre.org/api/cve/${id}`, 2 * 1024 * 1024);
        out.set(id, JSON.parse(txt) as CveAwgRecord);
      } catch {
        // Non-fatal: KEV name/description remains intact without inventing anything.
      }
    })
  );
  return out;
}

async function main() {
  if (!fs.existsSync(ATTACK_GRAPH_PATH)) {
    throw new Error('Stage 2 output missing. Run scripts/build-attack-kg.ts first.');
  }
  const retrievedAt = new Date().toISOString();
  const baseAttackGraph = JSON.parse(fs.readFileSync(ATTACK_GRAPH_PATH, 'utf8')) as PublicKnowledgeGraphSnapshot;

  console.log('Fetching CISA KEV, CAPEC STIX 2.1, and CTID attack_to_cve...');
  const [kevText, capecText, ctidText] = await Promise.all([
    fetchText(CISA_KEV_URL),
    fetchText(CAPEC_STIX_URL),
    fetchText(CTID_ATTACK_TO_CVE_URL),
  ]);

  const kevCatalog = JSON.parse(kevText) as CisaKevCatalog;
  const capecBundle = JSON.parse(capecText) as { objects?: CapecStixObject[] };
  const capecObjects = capecBundle.objects ?? [];
  const ctidRows = parseCtidAttackToCveCsv(ctidText);

  // Unique CWE numbers from KEV catalog
  const cweNumSet = new Set<string>();
  for (const v of kevCatalog.vulnerabilities) {
    for (const raw of v.cwes ?? []) {
      const m = raw.toUpperCase().match(/CWE-(\d+)/);
      if (m) cweNumSet.add(m[1]);
    }
  }
  const cweNums = Array.from(cweNumSet).sort((a, b) => Number(a) - Number(b));
  const kevCveIds = kevCatalog.vulnerabilities.map((v) => v.cveID.toUpperCase());

  // Enrich CVE List v5.1 for priority KEV CVEs + 20 newest additions (polite, fast)
  const newestIds = [...kevCatalog.vulnerabilities]
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, 20)
    .map((v) => v.cveID.toUpperCase());
  const cveDetailTargets = Array.from(new Set([...PRIORITY_CVES, ...newestIds]));

  console.log(
    `Fetching FIRST EPSS (${kevCveIds.length} KEV CVEs), CWE API (${cweNums.length} CWEs), and CVE List v5.1 (${cveDetailTargets.length} records)...`
  );
  const [epssResult, cweMap, cveDetails] = await Promise.all([
    fetchEpssBatched(kevCveIds),
    fetchCweBatched(cweNums),
    fetchCveDetailsSample(cveDetailTargets),
  ]);

  const rawSnapshots: RawSnapshotMeta[] = [
    makeRawMeta(
      'cisa-kev',
      'CISA Known Exploited Vulnerabilities Catalog',
      CISA_KEV_URL,
      'json',
      'Public Domain (U.S. Government / CISA)',
      kevCatalog.catalogVersion,
      kevText,
      retrievedAt
    ),
    makeRawMeta(
      'mitre-capec-stix',
      'MITRE CAPEC STIX 2.1',
      CAPEC_STIX_URL,
      'stix-2.1-json',
      'MITRE CAPEC Terms of Use (mitre/cti)',
      '2.1',
      capecText,
      retrievedAt
    ),
    makeRawMeta(
      'ctid-attack-to-cve',
      'MITRE CTID attack_to_cve Mappings',
      CTID_ATTACK_TO_CVE_URL,
      'csv',
      'Apache-2.0 (center-for-threat-informed-defense/attack_to_cve)',
      'master',
      ctidText,
      retrievedAt
    ),
    {
      source_id: 'first-epss',
      source_name: 'FIRST EPSS API v1',
      url: 'https://api.first.org/data/v1/epss',
      format: 'json-api',
      license: 'Open Public API (FIRST.org)',
      version: epssResult.rows[0]?.date ?? 'v1',
      sha256: createHash('sha256').update(JSON.stringify(epssResult.rows)).digest('hex'),
      byte_length: epssResult.totalBytes,
      retrieved_at: retrievedAt,
      status: 'ok',
    },
    {
      source_id: 'mitre-cwe-api',
      source_name: 'MITRE CWE REST API v1',
      url: 'https://cwe-api.mitre.org/api/v1/cwe/weakness',
      format: 'json-api',
      license: 'MITRE CWE Terms of Use',
      version: 'v1',
      sha256: createHash('sha256').update(JSON.stringify([...cweMap.entries()])).digest('hex'),
      byte_length: JSON.stringify([...cweMap.entries()]).length,
      retrieved_at: retrievedAt,
      status: 'ok',
    },
    {
      source_id: 'mitre-cve-list-v5',
      source_name: 'MITRE CVE List (cveawg API v5.1)',
      url: 'https://cveawg.mitre.org/api/cve',
      format: 'cve-record-5.1-json',
      license: 'MITRE CVE Terms of Use',
      version: '5.1',
      sha256: createHash('sha256').update(JSON.stringify([...cveDetails.keys()])).digest('hex'),
      byte_length: cveDetails.size,
      retrieved_at: retrievedAt,
      status: 'ok',
    },
  ];

  console.log('Building Stage 3 delta store and validating combined graph...');
  const { deltaStore, mergedForValidation } = buildVulnKnowledgeGraph({
    baseAttackGraph,
    kevCatalog,
    epssRows: epssResult.rows,
    cweMap,
    capecObjects,
    cveDetails,
    ctidRows,
    rawSnapshots,
    retrievedAt,
  });

  const report = validateKnowledgeGraph(mergedForValidation);
  if (!report.valid) {
    console.error(`Validation FAILED (${report.errors.length} errors). Leaving previous outputs untouched.`);
    report.errors.slice(0, 15).forEach((e) => console.error(`  [${e.code}] ${e.table}: ${e.message}`));
    process.exit(1);
  }

  const basePublicEntityIds = new Set(baseAttackGraph.entities.map((e) => e.id));
  const publicDelta = buildPublicGraphSnapshot(deltaStore, basePublicEntityIds);
  [PUBLIC_OUT, MERGE_QUEUE_OUT, RAW_META_OUT].forEach((p) => {
    assertInsideRoot(p);
    fs.mkdirSync(path.dirname(p), { recursive: true });
  });

  const publicText = JSON.stringify(publicDelta);
  fs.writeFileSync(PUBLIC_OUT, publicText, 'utf8');
  fs.writeFileSync(MERGE_QUEUE_OUT, JSON.stringify(deltaStore.merge_candidates, null, 2), 'utf8');
  fs.writeFileSync(RAW_META_OUT, JSON.stringify(rawSnapshots, null, 2), 'utf8');

  const countType = (t: string) => deltaStore.entities.filter((e) => e.type === t).length;
  console.log('=== Stage 3 Vulnerabilities & Knowledge Summary ===');
  console.log(
    `Entities added: ${deltaStore.entities.length} (cve: ${countType('cve')}, cwe: ${countType('cwe')}, capec: ${countType('capec')}, vendor: ${countType('vendor')}, product: ${countType('product')}, case_study: ${countType('case_study')}, indicator: ${countType('indicator')})`
  );
  console.log(`Aliases added: ${deltaStore.aliases.length}`);
  console.log(`Relationships added: ${deltaStore.relationships.length}`);
  console.log(`Evidence rows added: ${deltaStore.evidence.length}`);
  console.log(`Metric history rows added: ${deltaStore.metric_history.length} (KEV + EPSS + CVSS)`);
  console.log(`Vendor merge candidates queued: ${deltaStore.merge_candidates.length}`);
  console.log(`Combined graph validation PASSED (0 errors, ${report.warnings.length} warnings)`);
  console.log(`Wrote ${path.relative(ROOT_DIR, PUBLIC_OUT)} (${(publicText.length / (1024 * 1024)).toFixed(2)} MB)`);
}

main().catch((err) => {
  console.error('Stage 3 ingestion failed:', err);
  process.exit(1);
});
