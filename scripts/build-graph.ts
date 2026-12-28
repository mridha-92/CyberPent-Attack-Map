import fs from 'node:fs';
import path from 'node:path';
import { runIngestionPipeline } from '../src/lib/pipelineEngine.ts';
import type { SyncRequestOptions } from '../src/types/graph.ts';

async function main() {
  const rawDomains = (process.env.SYNC_DOMAINS ?? 'enterprise,mobile,ics')
    .split(',')
    .map((d) => d.trim().toLowerCase())
    .filter((d): d is 'enterprise' | 'mobile' | 'ics' =>
      d === 'enterprise' || d === 'mobile' || d === 'ics'
    );

  const maxCves = Math.max(10, Math.min(Number(process.env.MAX_CVES ?? '60') || 60, 150));
  const includeD3fend = (process.env.INCLUDE_D3FEND ?? 'true').toLowerCase() !== 'false';
  const outputPath = path.resolve(process.cwd(), process.env.OUTPUT_PATH ?? 'public/data/attack-graph.json');

  const options: SyncRequestOptions = {
    domains: rawDomains.length > 0 ? rawDomains : ['enterprise', 'mobile', 'ics'],
    maxCves,
    includeCwe: true,
    includeCapec: true,
    includeD3fend,
    includeNvd: true,
    includeEpss: true,
  };

  console.log('[pipeline] Starting MITRE ATT&CK graph build:', options);
  const graph = await runIngestionPipeline(options, 'github-actions', process.env.NVD_API_KEY);

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, JSON.stringify(graph, null, 2), 'utf8');

  console.log(
    `[pipeline] Wrote ${graph.metadata.nodeCount} nodes and ${graph.metadata.edgeCount} edges to ${outputPath}`
  );
  for (const src of graph.metadata.sources) {
    console.log(`  - ${src.name}: ${src.status} (${src.itemCount})${src.message ? ` — ${src.message}` : ''}`);
  }
}

main().catch((err) => {
  console.error('[pipeline] Fatal error:', err);
  process.exit(1);
});
