import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { extractVulnerabilitiesFromGraph } from './src/data/attackMapSeed.ts';
import { BUNDLED_ATTACK_GRAPH } from './src/data/mitreSeed.ts';
import {
  ATTACK_OFFICIAL_SITE_URL,
  ATTACK_STIX_INDEX_URL,
  extractAttackOrgVersion,
  mergeDomainPayloads,
  normalizeDomainStixBundle,
  resolveDomainUrlsFromIndex,
  type StixBundle,
  type StixIndexJson,
} from './src/lib/attackStixNormalizer.ts';
import { ALLOWED_SYNC_HOSTS } from './src/lib/mitreCrosswalk.ts';
import { runIngestionPipeline } from './src/lib/pipelineEngine.ts';
import {
  DEFAULT_MAX_PER_STEP,
  DEFAULT_PAGE_LIMIT,
  exportEntitiesToCsv,
  KnowledgeGraphQueryEngine,
  MAX_PAGE_LIMIT,
  MAX_PER_STEP_CAP,
  clampInt,
} from './src/lib/knowledgeGraphQuery.ts';
import {
  ENTITY_STATUSES,
  ENTITY_TYPES,
  EVIDENCE_METHODS,
  type EntityStatus,
  type EntityType,
  type EvidenceMethod,
} from './src/types/knowledgeGraph.ts';
import type {
  KgCompactEdgesShard,
  KgDetailShard,
  KgManifest,
  KgSearchIndexShard,
  NamedPathId,
} from './src/types/kgQuery.ts';
import type { AttackMapDataset, MapDomain } from './src/types/attackMap.ts';
import type { AttackGraphData, SyncRequestOptions } from './src/types/graph.ts';

const PORT = Number(process.env.PORT ?? 3000);
const ROOT_DIR = process.cwd();
const DATA_DIR = path.resolve(ROOT_DIR, 'public/data');
const SNAPSHOT_FILE = path.resolve(DATA_DIR, 'attack-graph.json');
const STIX_CACHE_FILE = path.resolve(DATA_DIR, 'attack-stix-cache.json');
const STIX_EMBEDDED_FILE = path.resolve(DATA_DIR, 'attack-embedded-snapshot.json');
const WORKFLOW_FILE = path.resolve(ROOT_DIR, '.github/workflows/ingest-mitre-graph.yml');
const SCRIPT_FILE = path.resolve(ROOT_DIR, 'scripts/build-graph.ts');

const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const REFRESH_COOLDOWN_MS = 60 * 1000; // 60 seconds manual refresh rate limit
const MAX_RAW_STIX_BYTES = 60 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 25000;

let cachedGraph: AttackGraphData = BUNDLED_ATTACK_GRAPH;
let cachedAttackData: AttackMapDataset | null = null;
let cachedAtMs = 0;
let isSyncing = false;
let isRefreshingAttackData = false;
let lastManualRefreshMs = 0;

function isInsideDataDir(targetPath: string): boolean {
  const resolved = path.resolve(targetPath);
  return resolved.startsWith(DATA_DIR + path.sep);
}

function ensureSafeDataDir() {
  if (!DATA_DIR.startsWith(ROOT_DIR + path.sep)) {
    throw new Error('Invalid data directory');
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function assertAllowedHttpsUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error('Blocked non-HTTPS upstream URL.');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '169.254.169.254' ||
    !ALLOWED_SYNC_HOSTS.has(host)
  ) {
    throw new Error(`Upstream host not allowlisted: ${host}`);
  }
  return parsed.toString();
}

async function fetchAllowlistedText(url: string, maxBytes: number): Promise<string> {
  const safeUrl = assertAllowedHttpsUrl(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(safeUrl, {
      redirect: 'error',
      signal: controller.signal,
      headers: { 'User-Agent': 'CyberPent-Attack-Map/1.0' },
    });
    if (!res.ok) {
      throw new Error(`Upstream returned HTTP ${res.status}`);
    }
    const contentLen = Number(res.headers.get('content-length') ?? 0);
    if (contentLen > maxBytes) {
      throw new Error('Upstream response exceeded maximum allowed size.');
    }
    const text = await res.text();
    if (text.length > maxBytes) {
      throw new Error('Upstream payload exceeded maximum allowed size.');
    }
    return text;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchAllowlistedJson<T>(url: string): Promise<T> {
  const text = await fetchAllowlistedText(url, MAX_RAW_STIX_BYTES);
  return JSON.parse(text) as T;
}

function loadJsonIfValid<T>(filePath: string): T | null {
  try {
    if (!isInsideDataDir(filePath) || !fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch {
    return null;
  }
}

function loadInitialSnapshot(): AttackGraphData {
  const parsed = loadJsonIfValid<AttackGraphData>(SNAPSHOT_FILE);
  if (parsed && Array.isArray(parsed.nodes) && Array.isArray(parsed.edges) && parsed.nodes.length > 0) {
    return parsed;
  }
  return BUNDLED_ATTACK_GRAPH;
}

function loadInitialAttackDataset(): { data: AttackMapDataset | null; cachedAt: number } {
  const diskCache = loadJsonIfValid<{ cachedAt: number; dataset: AttackMapDataset }>(STIX_CACHE_FILE);
  if (
    diskCache &&
    typeof diskCache.cachedAt === 'number' &&
    diskCache.dataset &&
    Array.isArray(diskCache.dataset.tactics) &&
    diskCache.dataset.tactics.length > 0 &&
    Array.isArray(diskCache.dataset.software) &&
    diskCache.dataset.software.length >= 200
  ) {
    return { data: diskCache.dataset, cachedAt: diskCache.cachedAt };
  }
  const embedded = loadJsonIfValid<AttackMapDataset>(STIX_EMBEDDED_FILE);
  if (embedded && Array.isArray(embedded.tactics) && embedded.tactics.length > 0) {
    return {
      data: {
        ...embedded,
        meta: {
          ...embedded.meta,
          sourceMode: 'embedded',
          sourceState: 'embedded-fallback',
        },
      },
      cachedAt: 0,
    };
  }
  return { data: null, cachedAt: 0 };
}

cachedGraph = loadInitialSnapshot();
const bootAttack = loadInitialAttackDataset();
cachedAttackData = bootAttack.data;
cachedAtMs = bootAttack.cachedAt;

function saveAttackCache(dataset: AttackMapDataset, timestamp: number) {
  try {
    ensureSafeDataDir();
    if (!isInsideDataDir(STIX_CACHE_FILE)) return;
    fs.writeFileSync(
      STIX_CACHE_FILE,
      JSON.stringify({ cachedAt: timestamp, dataset }),
      'utf8'
    );
  } catch {
    // Non-fatal on read-only container filesystems.
  }
}

async function fetchOfficialSiteVersion(): Promise<string | undefined> {
  try {
    const html = await fetchAllowlistedText(ATTACK_OFFICIAL_SITE_URL, 3 * 1024 * 1024);
    return extractAttackOrgVersion(html);
  } catch {
    return undefined;
  }
}

async function fetchLatestNormalizedDataset(): Promise<AttackMapDataset> {
  const [stixIndex, officialSiteVersion] = await Promise.all([
    fetchAllowlistedJson<StixIndexJson>(ATTACK_STIX_INDEX_URL).catch(() => null),
    fetchOfficialSiteVersion(),
  ]);

  const resolved = resolveDomainUrlsFromIndex(stixIndex);
  const domains: MapDomain[] = ['enterprise', 'mobile', 'ics'];
  const payloads = await Promise.all(
    domains.map(async (domain) => {
      const target = resolved[domain];
      const bundle = await fetchAllowlistedJson<StixBundle>(target.url);
      // No artificial truncation caps: maintain full parity with attack.mitre.org
      return normalizeDomainStixBundle(bundle, domain, target.version, {
        maxDescription: 190,
      });
    })
  );

  // Merge latest enriched CVE/KEV/EPSS records from current graph cache
  const vulns = extractVulnerabilitiesFromGraph(cachedGraph);
  const now = Date.now();
  const entVersion = payloads.find((p) => p.domain === 'enterprise')?.version;
  const parityVerified = Boolean(
    officialSiteVersion && entVersion && officialSiteVersion === entVersion
  );

  return mergeDomainPayloads(payloads, vulns, {
    officialSiteVersion,
    parityVerified,
    sourceMode: 'live-sync',
    sourceState: 'live',
    updatedAt: new Date(now).toISOString(),
    cacheExpiresAt: new Date(now + CACHE_TTL_MS).toISOString(),
  });
}

async function resolveAttackDataset(forceRefresh: boolean): Promise<{
  dataset: AttackMapDataset;
  refreshed: boolean;
}> {
  const now = Date.now();
  const isFresh =
    cachedAttackData !== null &&
    cachedAtMs > 0 &&
    now - cachedAtMs < CACHE_TTL_MS &&
    cachedAttackData.meta.sourceState !== 'embedded-fallback';

  if (!forceRefresh && isFresh && cachedAttackData) {
    return {
      dataset: {
        ...cachedAttackData,
        meta: {
          ...cachedAttackData.meta,
          sourceState: 'cached',
          cacheExpiresAt: new Date(cachedAtMs + CACHE_TTL_MS).toISOString(),
          lastError: undefined,
        },
      },
      refreshed: false,
    };
  }

  try {
    const fresh = await fetchLatestNormalizedDataset();
    cachedAttackData = fresh;
    cachedAtMs = Date.now();
    saveAttackCache(fresh, cachedAtMs);
    return { dataset: fresh, refreshed: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to reach official MITRE STIX repository.';
    // 1. Fall back to last good cached dataset if available
    if (cachedAttackData && cachedAtMs > 0) {
      return {
        dataset: {
          ...cachedAttackData,
          meta: {
            ...cachedAttackData.meta,
            sourceState: 'stale-cache',
            lastError: msg,
          },
        },
        refreshed: false,
      };
    }
    // 2. Fall back to build-time embedded snapshot
    const embedded = loadJsonIfValid<AttackMapDataset>(STIX_EMBEDDED_FILE);
    if (embedded) {
      cachedAttackData = {
        ...embedded,
        meta: {
          ...embedded.meta,
          sourceMode: 'embedded',
          sourceState: 'embedded-fallback',
          lastError: msg,
        },
      };
      return { dataset: cachedAttackData, refreshed: false };
    }
    throw new Error(msg);
  }
}

function parseSyncOptions(body: unknown): SyncRequestOptions {
  const raw = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const allowedDomains = new Set<'enterprise' | 'mobile' | 'ics'>(['enterprise', 'mobile', 'ics']);
  const requestedDomains: Array<'enterprise' | 'mobile' | 'ics'> = Array.isArray(raw.domains)
    ? raw.domains
        .map((d) => String(d).toLowerCase())
        .filter((d): d is 'enterprise' | 'mobile' | 'ics' =>
          allowedDomains.has(d as 'enterprise' | 'mobile' | 'ics')
        )
    : ['enterprise', 'mobile', 'ics'];

  const rawMax = Number(raw.maxCves);
  const maxCves = Number.isFinite(rawMax) ? Math.max(10, Math.min(Math.round(rawMax), 120)) : 45;

  return {
    domains: requestedDomains.length > 0 ? requestedDomains : ['enterprise', 'mobile', 'ics'],
    maxCves,
    includeCwe: raw.includeCwe !== false,
    includeCapec: raw.includeCapec !== false,
    includeD3fend: raw.includeD3fend !== false,
    includeNvd: raw.includeNvd !== false,
    includeEpss: raw.includeEpss !== false,
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '5mb' }));

  // Primary endpoint: trimmed, normalized MITRE ATT&CK STIX 2.1 dataset cached for 24 hours
  app.get('/api/attack-data', async (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    try {
      const { dataset } = await resolveAttackDataset(false);
      res.json(dataset);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to load MITRE ATT&CK data.';
      res.status(502).json({ error: message });
    }
  });

  // Rate-limited manual refresh endpoint (never forces direct browser STIX downloads)
  app.post('/api/attack-data/refresh', async (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    if (isRefreshingAttackData) {
      res.status(409).json({ error: 'A MITRE ATT&CK refresh is already in progress.' });
      return;
    }

    const elapsed = Date.now() - lastManualRefreshMs;
    if (lastManualRefreshMs > 0 && elapsed < REFRESH_COOLDOWN_MS) {
      const retryAfter = Math.ceil((REFRESH_COOLDOWN_MS - elapsed) / 1000);
      res.setHeader('Retry-After', String(retryAfter));
      res.status(429).json({
        error: `Refresh rate-limited. Try again in ${retryAfter}s.`,
        retryAfterSeconds: retryAfter,
      });
      return;
    }

    isRefreshingAttackData = true;
    lastManualRefreshMs = Date.now();
    try {
      // Refresh CVE/KEV/EPSS enrichment best-effort alongside STIX cache refresh
      try {
        const enriched = await runIngestionPipeline(
          {
            domains: ['enterprise', 'mobile', 'ics'],
            maxCves: 45,
            includeCwe: true,
            includeCapec: true,
            includeD3fend: true,
            includeNvd: true,
            includeEpss: true,
          },
          'live-sync',
          process.env.NVD_API_KEY
        );
        cachedGraph = enriched;
        ensureSafeDataDir();
        if (isInsideDataDir(SNAPSHOT_FILE)) {
          fs.writeFileSync(SNAPSHOT_FILE, JSON.stringify(enriched, null, 2), 'utf8');
        }
      } catch {
        // Non-fatal: continue with cached vulnerability enrichment if external CVE feeds fail.
      }

      const { dataset, refreshed } = await resolveAttackDataset(true);
      res.json({ dataset, refreshed });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to refresh MITRE ATT&CK data.';
      res.status(502).json({ error: message });
    } finally {
      isRefreshingAttackData = false;
    }
  });

  // Backwards-compatible legacy endpoints
  app.get('/api/graph', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(cachedGraph);
  });

  app.post('/api/sync', async (req: Request, res: Response) => {
    if (isSyncing) {
      res.status(409).json({ error: 'A data sync is already in progress. Please wait for it to finish.' });
      return;
    }

    isSyncing = true;
    try {
      const options = parseSyncOptions(req.body);
      const result = await runIngestionPipeline(options, 'live-sync', process.env.NVD_API_KEY);
      cachedGraph = result;

      try {
        ensureSafeDataDir();
        if (isInsideDataDir(SNAPSHOT_FILE)) {
          fs.writeFileSync(SNAPSHOT_FILE, JSON.stringify(result, null, 2), 'utf8');
        }
      } catch {
        // Non-fatal if container filesystem is read-only.
      }

      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to sync MITRE sources.';
      res.status(502).json({ error: message });
    } finally {
      isSyncing = false;
    }
  });

  app.get('/api/pipeline-files', (_req: Request, res: Response) => {
    let workflowYaml = '';
    let scriptSource = '';

    try {
      if (fs.existsSync(WORKFLOW_FILE)) {
        workflowYaml = fs.readFileSync(WORKFLOW_FILE, 'utf8');
      }
      if (fs.existsSync(SCRIPT_FILE)) {
        scriptSource = fs.readFileSync(SCRIPT_FILE, 'utf8');
      }
    } catch {
      res.status(500).json({ error: 'Unable to read pipeline files.' });
      return;
    }

    res.json({
      workflowPath: '.github/workflows/ingest-mitre-graph.yml',
      workflowYaml,
      scriptPath: 'scripts/build-graph.ts',
      scriptSource,
      outputPath: 'public/data/attack-graph.json',
    });
  });

  // ---- Stage 4: Read-only, rate-limited Knowledge Graph API mirror routes ----
  const KG_DIR = path.resolve(DATA_DIR, 'kg');
  const KG_DETAILS_DIR = path.resolve(KG_DIR, 'details');
  const KG_RATE_WINDOW_MS = 60 * 1000;
  const KG_RATE_MAX_REQ = 120;
  const kgRateBuckets = new Map<string, { count: number; resetAt: number }>();
  const kgDetailCache = new Map<string, KgDetailShard>();
  let kgEngine: KnowledgeGraphQueryEngine | null = null;
  let kgLoadedMtime = 0;

  const ALLOWED_ENTITY_TYPES = new Set<string>(ENTITY_TYPES);
  const ALLOWED_METHODS = new Set<string>(EVIDENCE_METHODS);
  const ALLOWED_STATUSES = new Set<string>(ENTITY_STATUSES);
  const ALLOWED_PATHS = new Set<string>(['cve-to-mitigation', 'group-to-mitigation', 'malware-to-detection']);

  const loadKgEngine = (): KnowledgeGraphQueryEngine | null => {
    const manifestPath = path.resolve(KG_DIR, 'manifest.json');
    if (!isInsideDataDir(manifestPath) || !fs.existsSync(manifestPath)) return null;
    const mtime = fs.statSync(manifestPath).mtimeMs;
    if (kgEngine && mtime === kgLoadedMtime) return kgEngine;

    const manifest = loadJsonIfValid<KgManifest>(manifestPath);
    const searchIndex = loadJsonIfValid<KgSearchIndexShard>(path.resolve(KG_DIR, 'search-index.json'));
    const compactEdges = loadJsonIfValid<KgCompactEdgesShard>(path.resolve(KG_DIR, 'edges-compact.json'));
    if (!manifest || !searchIndex || !compactEdges) return null;

    kgDetailCache.clear();
    kgEngine = new KnowledgeGraphQueryEngine(manifest, searchIndex, compactEdges, (shardName) => {
      if (!/^[a-z_]+$/.test(shardName)) return null;
      const cached = kgDetailCache.get(shardName);
      if (cached) return cached;
      const shardPath = path.resolve(KG_DETAILS_DIR, `${shardName}.json`);
      if (!isInsideDataDir(shardPath)) return null;
      const loaded = loadJsonIfValid<KgDetailShard>(shardPath);
      if (loaded) kgDetailCache.set(shardName, loaded);
      return loaded;
    });
    kgLoadedMtime = mtime;
    return kgEngine;
  };

  const parseCsvEnum = <T extends string>(raw: unknown, allowed: Set<string>): T[] => {
    if (typeof raw !== 'string' || !raw.trim()) return [];
    return raw
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s): s is T => allowed.has(s));
  };

  app.use('/api/kg', (req: Request, res: Response, next) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.method !== 'GET') {
      res.status(405).json({ error: 'Knowledge graph API is read-only (GET only).' });
      return;
    }
    const now = Date.now();
    const key = req.ip || 'unknown';
    let bucket = kgRateBuckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      bucket = { count: 0, resetAt: now + KG_RATE_WINDOW_MS };
      kgRateBuckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > KG_RATE_MAX_REQ) {
      const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      res.status(429).json({ error: 'Rate limit exceeded. Please try again shortly.' });
      return;
    }
    next();
  });

  app.get('/api/kg/manifest', (_req: Request, res: Response) => {
    const engine = loadKgEngine();
    if (!engine) {
      res.status(503).json({ error: 'Knowledge graph shards are not built yet.' });
      return;
    }
    res.json(engine.manifest);
  });

  app.get('/api/kg/search', (req: Request, res: Response) => {
    const engine = loadKgEngine();
    if (!engine) {
      res.status(503).json({ error: 'Knowledge graph shards are not built yet.' });
      return;
    }
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 120) : '';
    const types = parseCsvEnum<EntityType>(req.query.types, ALLOWED_ENTITY_TYPES);
    const methods = parseCsvEnum<EvidenceMethod>(req.query.methods, ALLOWED_METHODS);
    const status = parseCsvEnum<EntityStatus>(req.query.status, ALLOWED_STATUSES);
    const kevOnly = req.query.kevOnly === 'true' || req.query.kevOnly === '1';
    const page = clampInt(req.query.page, 1, 1, 10000);
    const limit = clampInt(req.query.limit, DEFAULT_PAGE_LIMIT, 1, MAX_PAGE_LIMIT);

    res.json(engine.search({ q, types, methods, status, kevOnly, page, limit }));
  });

  app.get('/api/kg/entity/:id', (req: Request, res: Response) => {
    const engine = loadKgEngine();
    if (!engine) {
      res.status(503).json({ error: 'Knowledge graph shards are not built yet.' });
      return;
    }
    const entityId = String(req.params.id ?? '').trim().slice(0, 160);
    if (!entityId) {
      res.status(400).json({ error: 'Entity id is required.' });
      return;
    }
    const methods = parseCsvEnum<EvidenceMethod>(req.query.methods, ALLOWED_METHODS);
    const page = clampInt(req.query.page, 1, 1, 10000);
    const limit = clampInt(req.query.limit, 50, 1, MAX_PAGE_LIMIT);
    const detail = engine.getEntityDetail(entityId, { methods, page, limit });
    if (!detail) {
      res.status(404).json({ error: 'Entity not found.' });
      return;
    }
    res.json(detail);
  });

  app.get('/api/kg/paths/:pathName', (req: Request, res: Response) => {
    const engine = loadKgEngine();
    if (!engine) {
      res.status(503).json({ error: 'Knowledge graph shards are not built yet.' });
      return;
    }
    const pathName = String(req.params.pathName ?? '').trim();
    if (!ALLOWED_PATHS.has(pathName)) {
      res.status(400).json({ error: 'Unknown named path.' });
      return;
    }
    const startId = typeof req.query.id === 'string' ? req.query.id.trim().slice(0, 160) : '';
    if (!startId) {
      res.status(400).json({ error: 'Query parameter "id" is required.' });
      return;
    }
    const methods = parseCsvEnum<EvidenceMethod>(req.query.methods, ALLOWED_METHODS);
    const maxPerStep = clampInt(req.query.maxPerStep, DEFAULT_MAX_PER_STEP, 1, MAX_PER_STEP_CAP);
    const page = clampInt(req.query.page, 1, 1, 10000);
    const limit = clampInt(req.query.limit, DEFAULT_PAGE_LIMIT, 1, MAX_PAGE_LIMIT);
    const result = engine.traceNamedPath(pathName as NamedPathId, startId, { methods, maxPerStep, page, limit });
    if (!result) {
      res.status(404).json({ error: 'Starting entity not found.' });
      return;
    }
    res.json(result);
  });

  app.get('/api/kg/export.csv', (req: Request, res: Response) => {
    const engine = loadKgEngine();
    if (!engine) {
      res.status(503).json({ error: 'Knowledge graph shards are not built yet.' });
      return;
    }
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 120) : '';
    const types = parseCsvEnum<EntityType>(req.query.types, ALLOWED_ENTITY_TYPES);
    const methods = parseCsvEnum<EvidenceMethod>(req.query.methods, ALLOWED_METHODS);
    const status = parseCsvEnum<EntityStatus>(req.query.status, ALLOWED_STATUSES);
    const kevOnly = req.query.kevOnly === 'true' || req.query.kevOnly === '1';

    const rows: ReturnType<KnowledgeGraphQueryEngine['search']>['items'] = [];
    for (let page = 1; page <= 10; page++) {
      const resPage = engine.search({ q, types, methods, status, kevOnly, page, limit: MAX_PAGE_LIMIT });
      rows.push(...resPage.items);
      if (page >= resPage.total_pages) break;
    }
    const csv = exportEntitiesToCsv(rows.map((m) => m.entity));
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="cyberpent-kg-export.csv"');
    res.send(csv);
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });

    // Vite 8 injects /@vite/client with a fallback HMR WebSocket targeting port 24678
    // even when hmr: false and ws: false are set in middleware mode. Behind a single-port
    // HTTPS proxy that socket fails with "WebSocket closed without opened." Serve a minimal
    // dev shim exporting the exact client API used by CSS and React modules without a socket.
    const viteClientShim = `
const sheetsMap = new Map();
const linkSheetsMap = new Map();
if (typeof document !== "undefined") {
  document.querySelectorAll("style[data-vite-dev-id]").forEach((el) => {
    sheetsMap.set(el.getAttribute("data-vite-dev-id"), el);
  });
  document.querySelectorAll('link[rel="stylesheet"][data-vite-dev-id]').forEach((el) => {
    linkSheetsMap.set(el.getAttribute("data-vite-dev-id"), el);
  });
}
let lastInsertedStyle;
export function updateStyle(id, content) {
  if (linkSheetsMap.has(id)) return;
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement("style");
    style.setAttribute("type", "text/css");
    style.setAttribute("data-vite-dev-id", id);
    style.textContent = content;
    if (!lastInsertedStyle) {
      document.head.appendChild(style);
      setTimeout(() => { lastInsertedStyle = void 0; }, 0);
    } else {
      lastInsertedStyle.insertAdjacentElement("afterend", style);
    }
    lastInsertedStyle = style;
  } else if (style.textContent !== content) {
    style.textContent = content;
  }
  sheetsMap.set(id, style);
}
export function removeStyle(id) {
  if (linkSheetsMap.has(id)) {
    document.querySelectorAll('link[rel="stylesheet"][data-vite-dev-id="' + CSS.escape(id) + '"]').forEach((el) => el.remove());
    linkSheetsMap.delete(id);
  }
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
export function createHotContext() {
  const noop = () => {};
  return { data: {}, accept: noop, acceptExports: noop, dispose: noop, prune: noop, invalidate: noop, on: noop, off: noop, send: noop };
}
export function injectQuery(url, queryToInject) {
  if (url[0] !== "." && url[0] !== "/") return url;
  const pathname = url.replace(/[?#].*$/, "");
  const { search, hash } = new URL(url, "http://vite.dev");
  return pathname + "?" + queryToInject + (search ? "&" + search.slice(1) : "") + (hash || "");
}
export class ErrorOverlay extends HTMLElement {}
`.trimStart();

    app.get('/@vite/client', (_req: Request, res: Response) => {
      res.setHeader('Cache-Control', 'no-store');
      res.type('application/javascript').send(viteClientShim);
    });

    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CyberPent Attack Map server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
