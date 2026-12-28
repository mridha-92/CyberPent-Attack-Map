import fs from 'node:fs';
import path from 'node:path';
import { extractVulnerabilitiesFromGraph } from '../src/data/attackMapSeed.ts';
import { BUNDLED_ATTACK_GRAPH } from '../src/data/mitreSeed.ts';
import {
  ATTACK_OFFICIAL_SITE_URL,
  ATTACK_STIX_INDEX_URL,
  extractAttackOrgVersion,
  mergeDomainPayloads,
  normalizeDomainStixBundle,
  resolveDomainUrlsFromIndex,
  type StixBundle,
  type StixIndexJson,
} from '../src/lib/attackStixNormalizer.ts';
import { ALLOWED_SYNC_HOSTS } from '../src/lib/mitreCrosswalk.ts';
import type { MapDomain } from '../src/types/attackMap.ts';

function assertAllowed(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_SYNC_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Disallowed upstream URL: ${rawUrl}`);
  }
  return parsed.toString();
}

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(assertAllowed(url), {
    redirect: 'error',
    headers: { 'User-Agent': 'CyberPent-Attack-Map-BuildSnapshot/1.0' },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return (await res.json()) as T;
}

async function fetchOfficialSiteVersion(): Promise<string | undefined> {
  try {
    const res = await fetch(assertAllowed(ATTACK_OFFICIAL_SITE_URL), {
      redirect: 'error',
      headers: { 'User-Agent': 'CyberPent-Attack-Map-BuildSnapshot/1.0' },
    });
    if (!res.ok) return undefined;
    return extractAttackOrgVersion(await res.text());
  } catch {
    return undefined;
  }
}

async function main() {
  const [stixIndex, officialSiteVersion] = await Promise.all([
    fetchJson<StixIndexJson>(ATTACK_STIX_INDEX_URL),
    fetchOfficialSiteVersion(),
  ]);
  const resolved = resolveDomainUrlsFromIndex(stixIndex);
  const domains: MapDomain[] = ['enterprise', 'mobile', 'ics'];
  const payloads = [];

  for (const domain of domains) {
    const target = resolved[domain];
    console.log(`Fetching ${domain} (${target.version ?? 'latest'}) from ${target.url}...`);
    const bundle = await fetchJson<StixBundle>(target.url);
    const normalized = normalizeDomainStixBundle(bundle, domain, target.version, {
      maxDescription: 190,
    });
    console.log(
      `  -> ${domain} ${normalized.version}: ${normalized.tactics.length} tactics, ${normalized.techniques.filter((t) => !t.parentId).length} parent / ${normalized.techniques.filter((t) => Boolean(t.parentId)).length} sub, ${normalized.sharedTacticLinks.length} shared links, ${normalized.groups.length} groups, ${normalized.software.length} software, ${normalized.mitigations.length} mitigations`
    );
    payloads.push(normalized);
  }

  const ent = payloads.find((p) => p.domain === 'enterprise')!;
  const parityVerified = Boolean(officialSiteVersion && officialSiteVersion === ent.version);
  console.log(`Official site version: ${officialSiteVersion ?? 'unavailable'} | Parity verified: ${parityVerified}`);
  console.log('Enterprise tactics (ordered from x-mitre-matrix):');
  ent.tactics.forEach((t) =>
    console.log(`  ${String(t.order).padStart(2, '0')}. ${t.id} ${t.name} (${t.parentTechniqueCount} parent / ${t.subTechniqueCount} sub)`)
  );

  const vulns = extractVulnerabilitiesFromGraph(BUNDLED_ATTACK_GRAPH);
  const merged = mergeDomainPayloads(payloads, vulns, {
    officialSiteVersion,
    parityVerified,
    sourceMode: 'embedded',
    sourceState: 'embedded-fallback',
    updatedAt: new Date().toISOString(),
  });

  const outJsonPath = path.resolve(process.cwd(), 'public/data/attack-embedded-snapshot.json');
  fs.mkdirSync(path.dirname(outJsonPath), { recursive: true });
  const jsonText = JSON.stringify(merged);
  fs.writeFileSync(outJsonPath, jsonText, 'utf8');
  console.log(`Wrote ${outJsonPath} (${(jsonText.length / 1024).toFixed(1)} KB)`);

  const outTsPath = path.resolve(process.cwd(), 'src/data/embeddedAttackSnapshot.ts');
  const tsText = `import type { AttackMapDataset } from '../types/attackMap.ts';\n\n// Generated from official mitre-attack/attack-stix-data (${merged.meta.version}, attack.mitre.org parity=${parityVerified}).\n// Revoked and x_mitre_deprecated objects excluded; tactic order derived from x-mitre-matrix.\nexport const EMBEDDED_STIX_SNAPSHOT: AttackMapDataset = ${jsonText};\n`;
  fs.writeFileSync(outTsPath, tsText, 'utf8');
  console.log(`Wrote ${outTsPath} (${(tsText.length / 1024).toFixed(1)} KB)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
