import { List, Menu, Radar, RefreshCw, Search, Sparkles, Table2, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AboutDataDrawer } from './components/AboutDataDrawer.tsx';
import { DetailPanel } from './components/DetailPanel.tsx';
import { IndexDrawer } from './components/IndexDrawer.tsx';
import { KgEntityDrawer } from './components/KgEntityDrawer.tsx';
import { KgSearchModal } from './components/KgSearchModal.tsx';
import { KgTableOverlay } from './components/KgTableOverlay.tsx';
import { MatrixOverlay } from './components/MatrixOverlay.tsx';
import { MobileTacticList } from './components/MobileTacticList.tsx';
import {
  RadialMapSvg,
  type ExternalMapHighlight,
  type RadialMapHandle,
} from './components/RadialMapSvg.tsx';
import { EMBEDDED_STIX_SNAPSHOT } from './data/embeddedAttackSnapshot.ts';
import { loadKgEngine } from './lib/kgClient.ts';
import type { KnowledgeGraphQueryEngine } from './lib/knowledgeGraphQuery.ts';
import { parseUploadedJsonToDataset } from './lib/stixAdapter.ts';
import { TACTIC_PHASES } from './lib/tacticColors.ts';
import type {
  AttackMapDataset,
  DataSourceState,
  FooterIndexTab,
  MapDomain,
  MapLens,
  SelectedEntityRef,
} from './types/attackMap.ts';
import {
  ENTITY_STATUSES,
  ENTITY_TYPES,
  EVIDENCE_METHODS,
  type EntityStatus,
  type EntityType,
  type EvidenceMethod,
} from './types/knowledgeGraph.ts';

const DOMAIN_TABS: Array<{ id: MapDomain; label: string }> = [
  { id: 'enterprise', label: 'Enterprise' },
  { id: 'mobile', label: 'Mobile' },
  { id: 'ics', label: 'ICS' },
];

const LENS_TABS: Array<{ id: MapLens; label: string }> = [
  { id: 'techniques', label: 'Techniques' },
  { id: 'groups', label: 'Threat Groups' },
  { id: 'software', label: 'Software' },
];

const FOOTER_LINKS: Array<{ id: FooterIndexTab; label: string }> = [
  { id: 'tactics', label: 'Tactics' },
  { id: 'techniques', label: 'Techniques' },
  { id: 'groups', label: 'Groups' },
  { id: 'software', label: 'Software' },
  { id: 'mitigations', label: 'Mitigations' },
];

const PARTICLES_STORAGE_KEY = 'cyberpent-particles';

function readInitialParticles(): { enabled: boolean; reduced: boolean } {
  let reduced = false;
  try {
    reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    reduced = false;
  }
  try {
    const saved = window.localStorage.getItem(PARTICLES_STORAGE_KEY);
    if (saved === 'true') return { enabled: true, reduced };
    if (saved === 'false') return { enabled: false, reduced };
  } catch {
    // Ignore storage issues.
  }
  return { enabled: !reduced, reduced };
}

function inferKindFromId(id: string): SelectedEntityRef['kind'] {
  const upper = id.toUpperCase();
  if (upper.startsWith('TA')) return 'tactic';
  if (upper.startsWith('G')) return 'group';
  if (upper.startsWith('S')) return 'software';
  if (upper.startsWith('M')) return 'mitigation';
  if (upper.startsWith('CVE-')) return 'cve';
  return 'technique';
}

const ENTITY_TYPE_SET = new Set<string>(ENTITY_TYPES);
const EVIDENCE_METHOD_SET = new Set<string>(EVIDENCE_METHODS);
const ENTITY_STATUS_SET = new Set<string>(ENTITY_STATUSES);

function parseUrlHash(): {
  domain?: MapDomain;
  lens?: MapLens;
  selected?: SelectedEntityRef | null;
  kevOnly?: boolean;
  kgEntityId?: string | null;
  types?: EntityType[];
  methods?: EvidenceMethod[];
  statuses?: EntityStatus[];
  tableOpen?: boolean;
} {
  try {
    const raw = window.location.hash.replace(/^#/, '');
    if (!raw) return {};
    const [pathPart, queryPart] = raw.split('?');
    const segments = pathPart.split('/').filter(Boolean);
    const out: ReturnType<typeof parseUrlHash> = {};

    if (segments[0] === 'enterprise' || segments[0] === 'mobile' || segments[0] === 'ics') {
      out.domain = segments[0];
    }
    if (segments[1] === 'techniques' || segments[1] === 'groups' || segments[1] === 'software') {
      out.lens = segments[1];
    }
    if (segments[2]) {
      const id = decodeURIComponent(segments[2]);
      out.selected = { kind: inferKindFromId(id), id };
    }
    if (queryPart) {
      const params = new URLSearchParams(queryPart);
      if (params.get('kev') === '1') out.kevOnly = true;
      const kg = params.get('kg');
      if (kg) out.kgEntityId = kg;
      if (params.get('view') === 'table') out.tableOpen = true;
      const typesRaw = params.get('types');
      if (typesRaw) {
        out.types = typesRaw.split(',').filter((t): t is EntityType => ENTITY_TYPE_SET.has(t));
      }
      const methodsRaw = params.get('methods');
      if (methodsRaw) {
        out.methods = methodsRaw.split(',').filter((m): m is EvidenceMethod => EVIDENCE_METHOD_SET.has(m));
      }
      const statusRaw = params.get('status');
      if (statusRaw) {
        out.statuses = statusRaw.split(',').filter((s): s is EntityStatus => ENTITY_STATUS_SET.has(s));
      }
    }
    return out;
  } catch {
    return {};
  }
}

function formatSourceLabel(state: DataSourceState | undefined): string {
  switch (state) {
    case 'live':
      return 'Live';
    case 'cached':
      return '24h cache';
    case 'stale-cache':
      return 'Stale cache';
    case 'embedded-fallback':
      return 'Fallback';
    default:
      return 'Snapshot';
  }
}

function formatUpdatedDate(iso: string | undefined): string {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '—';
  return dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function RadarMark() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <circle cx="12" cy="12" r="9.5" stroke="rgba(154, 167, 184, 0.45)" strokeWidth="1.2" />
      <circle cx="12" cy="12" r="5" stroke="rgba(232, 238, 247, 0.52)" strokeWidth="0.9" strokeDasharray="1.8 2.2" />
      <line x1="12" y1="1.5" x2="12" y2="22.5" stroke="rgba(154, 167, 184, 0.34)" strokeWidth="0.9" />
      <line x1="1.5" y1="12" x2="22.5" y2="12" stroke="rgba(154, 167, 184, 0.34)" strokeWidth="0.9" />
      <circle cx="12" cy="12" r="2.1" fill="#ffb347" />
    </svg>
  );
}

function CornerCrosshairs() {
  const mark = (posClass: string) => (
    <svg
      width="11"
      height="11"
      viewBox="0 0 11 11"
      aria-hidden="true"
      className={`pointer-events-none fixed z-10 ${posClass}`}
    >
      <line x1="5.5" y1="0" x2="5.5" y2="11" stroke="rgba(148, 163, 184, 0.28)" strokeWidth="1" />
      <line x1="0" y1="5.5" x2="11" y2="5.5" stroke="rgba(148, 163, 184, 0.28)" strokeWidth="1" />
    </svg>
  );
  return (
    <>
      {mark('top-3 left-3')}
      {mark('top-3 right-3')}
      {mark('bottom-3 left-3')}
      {mark('bottom-3 right-3')}
    </>
  );
}

function ArchitecturalBackdrop() {
  return (
    <div
      aria-hidden="true"
      className="bp-architectural-grid pointer-events-none fixed inset-0 z-0"
    />
  );
}

export default function App() {
  const [initialHash] = useState(parseUrlHash);
  const [initialParticles] = useState(readInitialParticles);

  const [dataset, setDataset] = useState<AttackMapDataset>(EMBEDDED_STIX_SNAPSHOT);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [domain, setDomain] = useState<MapDomain>(initialHash.domain ?? 'enterprise');
  const [lens, setLens] = useState<MapLens>(initialHash.lens ?? 'techniques');
  const [kevOnly, setKevOnly] = useState<boolean>(initialHash.kevOnly ?? false);
  const [selected, setSelected] = useState<SelectedEntityRef | null>(initialHash.selected ?? null);

  const [findOpen, setFindOpen] = useState(false);
  const [matrixOpen, setMatrixOpen] = useState(false);
  const [tableOpen, setTableOpen] = useState<boolean>(initialHash.tableOpen ?? false);
  const [tableInitialQuery, setTableInitialQuery] = useState('');
  const [aboutOpen, setAboutOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [indexTab, setIndexTab] = useState<FooterIndexTab | null>(null);

  // Stage 5 unified Knowledge Graph state (URL-persisted filters + lazy static shards)
  const [kgEngine, setKgEngine] = useState<KnowledgeGraphQueryEngine | null>(null);
  const [kgLoading, setKgLoading] = useState(true);
  const [kgError, setKgError] = useState<string | null>(null);
  const [kgEntityId, setKgEntityId] = useState<string | null>(initialHash.kgEntityId ?? null);
  const [kgTypes, setKgTypes] = useState<EntityType[]>(initialHash.types ?? []);
  const [kgMethods, setKgMethods] = useState<EvidenceMethod[]>(initialHash.methods ?? []);
  const [kgStatuses, setKgStatuses] = useState<EntityStatus[]>(initialHash.statuses ?? []);

  const [particlesEnabled, setParticlesEnabled] = useState<boolean>(initialParticles.enabled);
  const [isSyncing, setIsSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState<string>('');
  const [isMobile, setIsMobile] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth < 768 : false
  );
  const [mobileView, setMobileView] = useState<'map' | 'list'>('map');
  const mapRef = useRef<RadialMapHandle | null>(null);

  // Track responsive breakpoint (< 768px switches to searchable tactic bar list + bottom sheet)
  useEffect(() => {
    const mq = window.matchMedia('(max-width: 767px)');
    const onChange = () => setIsMobile(mq.matches);
    onChange();
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setAnnouncement(msg);
    window.setTimeout(() => {
      setToast((curr) => (curr === msg ? null : curr));
    }, 3600);
  }, []);

  // Load trimmed MITRE ATT&CK STIX 2.1 data from 24-hour cached server proxy
  const fetchAttackData = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const res = await fetch('/api/attack-data', { cache: 'no-store' });
      const payload = await res.json();
      if (!res.ok) {
        throw new Error(payload?.error || `Failed to load data (${res.status})`);
      }
      setDataset(payload as AttackMapDataset);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to fetch server cache.';
      setLoadError(msg);
      // Keep embedded build-time v20.2 snapshot active so user never sees a blank page
      setDataset(EMBEDDED_STIX_SNAPSHOT);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAttackData();
  }, [fetchAttackData]);

  // Load compact static knowledge graph shards (manifest + search-index + edges-compact)
  useEffect(() => {
    let active = true;
    setKgLoading(true);
    loadKgEngine()
      .then((eng) => {
        if (!active) return;
        setKgEngine(eng);
        setKgError(null);
      })
      .catch((err) => {
        if (!active) return;
        setKgError(err instanceof Error ? err.message : 'Unable to load knowledge graph index.');
      })
      .finally(() => {
        if (active) setKgLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  // Synchronize domain / lens / selection / KG filters / Table View to URL hash
  useEffect(() => {
    const path = `${domain}/${lens}${selected ? `/${encodeURIComponent(selected.id)}` : ''}`;
    const params = new URLSearchParams();
    if (kevOnly) params.set('kev', '1');
    if (kgEntityId) params.set('kg', kgEntityId);
    if (kgTypes.length > 0) params.set('types', kgTypes.join(','));
    if (kgMethods.length > 0) params.set('methods', kgMethods.join(','));
    if (kgStatuses.length > 0) params.set('status', kgStatuses.join(','));
    if (tableOpen) params.set('view', 'table');
    const qs = params.toString();
    const nextHash = `#${path}${qs ? `?${qs}` : ''}`;
    if (window.location.hash !== nextHash) {
      window.history.replaceState(null, '', nextHash);
    }
  }, [domain, lens, selected, kevOnly, kgEntityId, kgTypes, kgMethods, kgStatuses, tableOpen]);

  // Handle browser back/forward or manual hash edits
  useEffect(() => {
    const onHashChange = () => {
      const parsed = parseUrlHash();
      if (parsed.domain) setDomain(parsed.domain);
      if (parsed.lens) setLens(parsed.lens);
      setKevOnly(Boolean(parsed.kevOnly));
      setSelected(parsed.selected ?? null);
      setKgEntityId(parsed.kgEntityId ?? null);
      setKgTypes(parsed.types ?? []);
      setKgMethods(parsed.methods ?? []);
      setKgStatuses(parsed.statuses ?? []);
      setTableOpen(Boolean(parsed.tableOpen));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Keyboard shortcuts: '/' opens Search, 'Escape' closes overlays / clears selection
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inField =
        target &&
        (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable);

      if (e.key === '/' && !inField && !findOpen) {
        e.preventDefault();
        setFindOpen(true);
      } else if (e.key === 'Escape') {
        if (findOpen) setFindOpen(false);
        else if (tableOpen) setTableOpen(false);
        else if (mobileMenuOpen) setMobileMenuOpen(false);
        else if (matrixOpen) setMatrixOpen(false);
        else if (aboutOpen) setAboutOpen(false);
        else if (indexTab) setIndexTab(null);
        else if (kgEntityId) setKgEntityId(null);
        else if (selected) {
          setSelected(null);
          setAnnouncement('Cleared selection.');
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [findOpen, tableOpen, mobileMenuOpen, matrixOpen, aboutOpen, indexTab, kgEntityId, selected]);

  // Build CISA KEV linked technique set (direct + parent inheritance for sub-techniques)
  const kevTechIds = useMemo(() => {
    const ids = new Set<string>();
    const directParents = new Set<string>();
    for (const v of dataset.vulnerabilities) {
      if (!v.kev) continue;
      for (const tid of v.techniqueIds) {
        ids.add(tid);
        directParents.add(tid.split('.')[0]);
      }
    }
    for (const t of dataset.techniques) {
      if (directParents.has(t.id) || (t.parentId && directParents.has(t.parentId))) {
        ids.add(t.id);
      }
    }
    return ids;
  }, [dataset.vulnerabilities, dataset.techniques]);

  // Live domain totals derived strictly from normalized STIX dataset
  const liveTotals = useMemo(() => {
    const tactics = dataset.tactics.filter((t) => t.domain === domain);
    const parentTechs = dataset.techniques.filter((t) => t.domains.includes(domain) && !t.parentId);
    const subTechs = dataset.techniques.filter((t) => t.domains.includes(domain) && Boolean(t.parentId));
    const groups = dataset.groups.filter((g) => g.domains.includes(domain));
    const kevCount = parentTechs.filter((t) => kevTechIds.has(t.id)).length;
    return {
      tactics: tactics.length,
      techniques: parentTechs.length,
      subTechniques: subTechs.length,
      groups: groups.length,
      kevCount,
    };
  }, [dataset, domain, kevTechIds]);

  const handleToggleParticles = () => {
    setParticlesEnabled((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(PARTICLES_STORAGE_KEY, String(next));
      } catch {
        // Ignore storage errors.
      }
      setAnnouncement(next ? 'Ambient particle flow enabled.' : 'Ambient particle flow disabled.');
      return next;
    });
  };

  // Compute radial map highlight whenever a Knowledge Graph entity is opened
  const externalMapHighlight = useMemo<ExternalMapHighlight | null>(() => {
    if (!kgEntityId || !kgEngine) return null;
    const row = kgEngine.resolveEntity(kgEntityId);
    if (!row) return null;
    const related = kgEngine.getRelatedTechniques(row.id, 30);
    if (related.length === 0) return null;
    const dashed = related.some((r) => r.reliability !== 'official') || row.methods.some((m) => m !== 'official');
    return {
      label: row.external_id,
      subLabel: `${related.length} linked tech`,
      techIds: new Set(related.map((r) => r.external_id)),
      dashed,
    };
  }, [kgEntityId, kgEngine]);

  const handleGoHome = () => {
    setFindOpen(false);
    setMatrixOpen(false);
    setTableOpen(false);
    setAboutOpen(false);
    setMobileMenuOpen(false);
    setIndexTab(null);
    setSelected(null);
    setKgEntityId(null);
    setDomain('enterprise');
    setLens('techniques');
    setKevOnly(false);
    mapRef.current?.resetView();
    setAnnouncement('Reset to Enterprise techniques overview.');
  };

  const handlePickKgEntity = (entityId: string) => {
    setSelected(null);
    setKgEntityId(entityId);
    setAnnouncement(`Opened knowledge graph entity ${entityId}.`);
  };

  const handleSelectEntity = (ref: SelectedEntityRef | null) => {
    if (ref) setKgEntityId(null);
    setSelected(ref);
  };

  const handleFocusFromOverlay = (ref: SelectedEntityRef, targetDomain?: MapDomain) => {
    if (targetDomain && targetDomain !== domain) {
      setDomain(targetDomain);
    }
    if (ref.kind === 'group') setLens('groups');
    else if (ref.kind === 'software') setLens('software');
    else if (ref.kind === 'technique' || ref.kind === 'tactic') setLens('techniques');

    setSelected(ref);
    setAnnouncement(`Focused ${ref.kind} ${ref.id}.`);
    window.setTimeout(() => mapRef.current?.focusEntity(ref), 80);
  };

  // Rate-limited server refresh (never downloads STIX directly in browser)
  const handleSyncRefresh = async () => {
    setIsSyncing(true);
    setSyncError(null);
    try {
      const res = await fetch('/api/attack-data/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const payload = await res.json();
      if (!res.ok) {
        throw new Error(payload?.error || `Refresh failed (${res.status})`);
      }
      const next = payload.dataset as AttackMapDataset;
      setDataset(next);
      const stateLabel = formatSourceLabel(next.meta.sourceState);
      showToast(`MITRE ATT&CK ${next.meta.version} updated (${stateLabel}).`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to refresh cache.';
      setSyncError(msg);
      showToast(msg);
    } finally {
      setIsSyncing(false);
    }
  };

  const handleUploadFile = async (file: File) => {
    const text = await file.text();
    const parsed = parseUploadedJsonToDataset(text, file.size);
    setDataset(parsed);
    setSelected(null);
    setAboutOpen(false);
    mapRef.current?.resetView();
    showToast(`Loaded ${parsed.meta.title}.`);
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(dataset, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberpent-attack-map-${domain}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Exported cyberpent-attack-map-${domain}.json`);
  };

  const handleRestoreEmbedded = () => {
    setDataset(EMBEDDED_STIX_SNAPSHOT);
    setDomain('enterprise');
    setLens('techniques');
    setSelected(null);
    setSyncError(null);
    setKevOnly(false);
    mapRef.current?.resetView();
    showToast(`Restored embedded snapshot (${EMBEDDED_STIX_SNAPSHOT.meta.version}).`);
  };

  const sourceState = dataset.meta.sourceState ?? 'embedded-fallback';
  const isFallback = sourceState === 'embedded-fallback' || sourceState === 'stale-cache';

  return (
    <div
      className="relative flex h-dvh flex-col overflow-hidden"
      style={{ color: 'var(--bp-ink)' }}
    >
      <ArchitecturalBackdrop />
      <CornerCrosshairs />

      {/* Screen-reader live region */}
      <div className="sr-only" role="status" aria-live="polite">
        {announcement}
      </div>

      {/* Top Instrument Bar Wrapper (keeps mobile overflow menu flush beneath notched header) */}
      <div className="relative z-30 shrink-0">
      <header className="bp-safe-top bp-safe-x flex min-h-14 items-center justify-between gap-2 sm:gap-3 sm:px-6 lg:px-8">
        {/* Top Left: Logo & Wordmark */}
        <button
          type="button"
          onClick={handleGoHome}
          aria-label="CyberPent Attack Map Home"
          className="inline-flex min-h-[44px] shrink-0 items-center gap-2 whitespace-nowrap sm:gap-2.5 focus:outline-none focus-visible:ring-1"
        >
          <RadarMark />
          <span
            className="font-mono text-[12px] font-semibold uppercase tracking-[0.12em] sm:text-[13px] sm:tracking-[0.14em]"
            style={{ color: 'var(--bp-ink)' }}
          >
            CyberPent<span className="hidden sm:inline"> Attack Map</span>
          </span>
        </button>

        {/* Top Centre (Desktop / Tablet): Domain + Lens + KEV Filter + Matrix View */}
        <div className="hidden min-w-0 items-center gap-3 md:flex lg:gap-4">
          <div
            className="inline-flex items-center border p-0.5"
            style={{ borderColor: 'var(--bp-line)', backgroundColor: 'rgba(11, 15, 22, 0.72)' }}
            role="group"
            aria-label="MITRE ATT&CK domain"
          >
            {DOMAIN_TABS.map((tab) => {
              const active = domain === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setDomain(tab.id);
                    setSelected(null);
                    mapRef.current?.resetView();
                    setAnnouncement(`Switched to ${tab.label} domain.`);
                  }}
                  className="cp-transition inline-flex min-h-[38px] shrink-0 items-center whitespace-nowrap px-2.5 py-1 text-[12px] font-medium lg:min-h-[30px] lg:px-3"
                  style={{
                    backgroundColor: active ? 'var(--bp-ink)' : 'transparent',
                    color: active ? 'var(--bp-ink-dark)' : 'var(--bp-muted)',
                  }}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div
            className="hidden items-center gap-3 xl:flex"
            role="group"
            aria-label="Map view lens"
          >
            {LENS_TABS.map((tab) => {
              const active = lens === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setLens(tab.id);
                    setSelected(null);
                    setAnnouncement(`Switched lens to ${tab.label}.`);
                  }}
                  className={`cp-transition whitespace-nowrap shrink-0 font-mono text-[12px] ${active ? 'underline underline-offset-4' : 'hover:text-[var(--bp-ink)]'}`}
                  style={{
                    color: active ? 'var(--bp-ink)' : 'var(--bp-muted)',
                    textDecorationColor: active ? 'var(--bp-accent)' : undefined,
                  }}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            aria-pressed={kevOnly}
            onClick={() => {
              setKevOnly((prev) => {
                const next = !prev;
                setAnnouncement(next ? 'Filtering to CISA KEV linked techniques.' : 'Showing all techniques.');
                return next;
              });
            }}
            className="cp-transition inline-flex h-11 shrink-0 items-center whitespace-nowrap border px-3 font-mono text-[12px] lg:h-8 lg:px-2.5"
            style={{
              backgroundColor: kevOnly ? 'var(--bp-accent-soft)' : 'transparent',
              borderColor: kevOnly ? 'var(--bp-accent)' : 'var(--bp-line)',
              color: kevOnly ? 'var(--bp-accent)' : 'var(--bp-muted)',
            }}
          >
            KEV{kevOnly ? ` (${liveTotals.kevCount})` : ''}
          </button>

          <button
            type="button"
            onClick={() => setMatrixOpen(true)}
            className="cp-transition hidden h-8 shrink-0 items-center whitespace-nowrap border px-2.5 font-mono text-[12px] hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)] lg:inline-flex"
            style={{
              borderColor: 'var(--bp-line)',
              color: 'var(--bp-muted)',
            }}
          >
            Matrix View
          </button>

          <button
            type="button"
            onClick={() => setTableOpen(true)}
            className="cp-transition hidden h-8 shrink-0 items-center gap-1.5 whitespace-nowrap border px-2.5 font-mono text-[12px] hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)] lg:inline-flex"
            style={{
              borderColor: tableOpen ? 'var(--bp-accent)' : 'var(--bp-line)',
              color: tableOpen ? 'var(--bp-accent)' : 'var(--bp-muted)',
            }}
          >
            <Table2 className="h-3.5 w-3.5" />
            <span>Table</span>
          </button>
        </div>

        {/* Top Right: Search (/), Particles Toggle, Mobile Menu */}
        <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
          {/* Keep KEV active state visibly indicated on mobile */}
          {isMobile && (
            <button
              type="button"
              aria-pressed={kevOnly}
              onClick={() => setKevOnly((prev) => !prev)}
              className="cp-transition inline-flex h-11 min-w-[44px] items-center justify-center whitespace-nowrap border px-2.5 font-mono text-[12px]"
              style={{
                backgroundColor: kevOnly ? 'var(--bp-accent-soft)' : 'transparent',
                borderColor: kevOnly ? 'var(--bp-accent)' : 'var(--bp-line)',
                color: kevOnly ? 'var(--bp-accent)' : 'var(--bp-muted)',
              }}
            >
              KEV
            </button>
          )}

          <button
            type="button"
            onClick={() => setFindOpen(true)}
            aria-label="Open search (shortcut slash)"
            className="cp-transition inline-flex h-11 min-w-[44px] shrink-0 items-center justify-center gap-2 whitespace-nowrap border px-2.5 text-[12px] font-medium hover:border-[var(--bp-line-hover)] sm:px-3 lg:h-8 lg:min-w-0"
            style={{
              borderColor: 'var(--bp-line)',
              backgroundColor: 'rgba(11, 15, 22, 0.72)',
              color: 'var(--bp-ink)',
            }}
          >
            <Search className="h-4 w-4 lg:h-3.5 lg:w-3.5" />
            <span className="hidden sm:inline">Search</span>
            <span className="hidden font-mono text-[12px] md:inline" style={{ color: 'var(--bp-muted)' }}>
              /
            </span>
          </button>

          <button
            type="button"
            aria-pressed={particlesEnabled}
            aria-label="Toggle flow particles"
            title={particlesEnabled ? 'Disable flow particles' : 'Enable flow particles'}
            onClick={handleToggleParticles}
            className="cp-transition hidden h-11 w-11 shrink-0 items-center justify-center border hover:border-[var(--bp-line-hover)] md:inline-flex lg:h-8 lg:w-8"
            style={{
              borderColor: particlesEnabled ? 'var(--bp-accent)' : 'var(--bp-line)',
              color: particlesEnabled ? 'var(--bp-accent)' : 'var(--bp-muted)',
              backgroundColor: particlesEnabled ? 'var(--bp-accent-soft)' : 'transparent',
            }}
          >
            <Sparkles className="h-4 w-4 lg:h-3.5 lg:w-3.5" />
          </button>

          <button
            type="button"
            aria-label="Open controls menu"
            aria-expanded={mobileMenuOpen}
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="cp-transition inline-flex h-11 w-11 shrink-0 items-center justify-center border hover:border-[var(--bp-line-hover)] md:hidden"
            style={{
              borderColor: 'var(--bp-line)',
              color: 'var(--bp-ink)',
            }}
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </header>

      {/* Mobile Overflow Menu (anchored flush beneath header) */}
      {mobileMenuOpen && isMobile && (
        <div
          className="bp-safe-x bp-safe-bottom bp-scroll-touch absolute inset-x-0 top-full z-40 max-h-[calc(100dvh-4rem)] overflow-y-auto border-b py-4"
          style={{
            backgroundColor: 'rgba(11, 15, 22, 0.98)',
            borderColor: 'var(--bp-line)',
          }}
        >
          <div className="space-y-3 text-[13px]">
            <div className="grid grid-cols-3 gap-2">
              {LENS_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setLens(tab.id);
                    setSelected(null);
                    setMobileMenuOpen(false);
                  }}
                  className="inline-flex min-h-[44px] items-center justify-center border px-2 font-mono text-[11px]"
                  style={{
                    borderColor: lens === tab.id ? 'var(--bp-accent)' : 'var(--bp-line)',
                    color: lens === tab.id ? 'var(--bp-accent)' : 'var(--bp-ink)',
                  }}
                >
                  {tab.id === 'groups' ? 'Groups' : tab.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-3 gap-2">
              <button
                type="button"
                onClick={() => {
                  setMatrixOpen(true);
                  setMobileMenuOpen(false);
                }}
                className="inline-flex min-h-[44px] items-center justify-center border px-2 font-mono text-[11px]"
                style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
              >
                Matrix
              </button>
              <button
                type="button"
                onClick={() => {
                  setTableOpen(true);
                  setMobileMenuOpen(false);
                }}
                className="inline-flex min-h-[44px] items-center justify-center border px-2 font-mono text-[11px]"
                style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
              >
                Table
              </button>
              <button
                type="button"
                onClick={handleToggleParticles}
                className="inline-flex min-h-[44px] items-center justify-center border px-2 font-mono text-[11px]"
                style={{
                  borderColor: particlesEnabled ? 'var(--bp-accent)' : 'var(--bp-line)',
                  color: particlesEnabled ? 'var(--bp-accent)' : 'var(--bp-muted)',
                }}
              >
                Particles: {particlesEnabled ? 'On' : 'Off'}
              </button>
            </div>

            <div className="flex items-center justify-between gap-2 border-t pt-3" style={{ borderColor: 'var(--bp-line-soft)' }}>
              <div className="min-w-0 font-mono text-[11px]" style={{ color: isFallback ? 'var(--bp-accent)' : 'var(--bp-muted)' }}>
                {dataset.meta.version} · {formatSourceLabel(sourceState)} · {formatUpdatedDate(dataset.meta.updatedAt)}
              </div>
              <button
                type="button"
                onClick={handleSyncRefresh}
                disabled={isSyncing}
                className="inline-flex min-h-[44px] shrink-0 items-center gap-1.5 border px-3 font-mono text-[12px] disabled:opacity-50"
                style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isSyncing ? 'animate-spin' : ''}`} />
                <span>{isSyncing ? 'Syncing' : 'Sync'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
      </div>

      {/* Compact Secondary Control Strip for Tablet (768-1279px) & Mobile domain + Map/List switch */}
      <div className="bp-safe-x relative z-20 flex shrink-0 items-center justify-center gap-2 pb-1.5 xl:hidden">
        <div className="flex w-full max-w-md items-center justify-between gap-2 md:hidden">
          <div
            className="inline-flex min-w-0 items-center border p-0.5"
            style={{ borderColor: 'var(--bp-line)', backgroundColor: 'rgba(11, 15, 22, 0.72)' }}
            role="group"
            aria-label="MITRE ATT&CK domain"
          >
            {DOMAIN_TABS.map((tab) => {
              const active = domain === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setDomain(tab.id);
                    setSelected(null);
                    mapRef.current?.resetView();
                  }}
                  className="cp-transition inline-flex min-h-[40px] items-center justify-center whitespace-nowrap px-2 text-[11.5px] font-medium"
                  style={{
                    backgroundColor: active ? 'var(--bp-ink)' : 'transparent',
                    color: active ? 'var(--bp-ink-dark)' : 'var(--bp-muted)',
                  }}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {/* Mobile Map / List toggle (defaults to Map View) */}
          <div
            className="inline-flex shrink-0 items-center border p-0.5"
            style={{ borderColor: 'var(--bp-line)', backgroundColor: 'rgba(11, 15, 22, 0.72)' }}
            role="group"
            aria-label="Mobile view mode"
          >
            <button
              type="button"
              aria-pressed={mobileView === 'map'}
              onClick={() => {
                setMobileView('map');
                setAnnouncement('Switched to radial map view.');
              }}
              className="cp-transition inline-flex min-h-[40px] items-center gap-1 whitespace-nowrap px-2 font-mono text-[11px]"
              style={{
                backgroundColor: mobileView === 'map' ? 'var(--bp-accent-soft)' : 'transparent',
                color: mobileView === 'map' ? 'var(--bp-accent)' : 'var(--bp-muted)',
              }}
            >
              <Radar className="h-3.5 w-3.5" />
              <span>Map</span>
            </button>
            <button
              type="button"
              aria-pressed={mobileView === 'list'}
              onClick={() => {
                setMobileView('list');
                setAnnouncement('Switched to tactic list view.');
              }}
              className="cp-transition inline-flex min-h-[40px] items-center gap-1 whitespace-nowrap px-2 font-mono text-[11px]"
              style={{
                backgroundColor: mobileView === 'list' ? 'var(--bp-accent-soft)' : 'transparent',
                color: mobileView === 'list' ? 'var(--bp-accent)' : 'var(--bp-muted)',
              }}
            >
              <List className="h-3.5 w-3.5" />
              <span>List</span>
            </button>
          </div>
        </div>

        <div className="hidden items-center gap-2 md:flex" role="group" aria-label="Map view lens">
          {LENS_TABS.map((tab) => {
            const active = lens === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setLens(tab.id);
                  setSelected(null);
                }}
                className={`cp-transition inline-flex min-h-[44px] items-center px-2 font-mono text-[12px] lg:min-h-[36px] ${active ? 'underline underline-offset-4' : ''}`}
                style={{
                  color: active ? 'var(--bp-ink)' : 'var(--bp-muted)',
                  textDecorationColor: active ? 'var(--bp-accent)' : undefined,
                }}
              >
                {tab.label}
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => setMatrixOpen(true)}
            className="inline-flex min-h-[44px] items-center px-2 font-mono text-[12px] underline underline-offset-4 lg:hidden"
            style={{ color: 'var(--bp-muted)', textDecorationColor: 'var(--bp-line)' }}
          >
            Matrix View
          </button>
          <button
            type="button"
            onClick={() => setTableOpen(true)}
            className="inline-flex min-h-[44px] items-center px-2 font-mono text-[12px] underline underline-offset-4 lg:hidden"
            style={{ color: tableOpen ? 'var(--bp-accent)' : 'var(--bp-muted)', textDecorationColor: 'var(--bp-line)' }}
          >
            Table
          </button>
        </div>
      </div>

      {/* Main Viewport: Full-bleed radial chord map */}
      <main className="relative z-10 min-h-0 flex-1 overflow-hidden">
        {loadError && (
          <div
            role="alert"
            className="absolute top-2 left-1/2 z-30 flex -translate-x-1/2 items-center gap-3 border px-3.5 py-1.5 font-mono text-[12px]"
            style={{
              backgroundColor: 'rgba(11, 15, 22, 0.94)',
              borderColor: 'var(--bp-accent)',
              color: 'var(--bp-accent)',
            }}
          >
            <span>Using embedded fallback ({dataset.meta.version})</span>
            <button
              type="button"
              onClick={fetchAttackData}
              className="underline underline-offset-2"
              style={{ color: 'var(--bp-ink)' }}
            >
              Retry
            </button>
          </div>
        )}

        {isLoading && dataset.tactics.length === 0 ? (
          <div className="flex h-full items-center justify-center font-mono text-[13px]" style={{ color: 'var(--bp-muted)' }}>
            Loading MITRE ATT&amp;CK STIX 2.1…
          </div>
        ) : isMobile && mobileView === 'list' ? (
          <MobileTacticList
            dataset={dataset}
            domain={domain}
            lens={lens}
            kevOnly={kevOnly}
            kevTechIds={kevTechIds}
            selected={selected}
            onSelect={handleSelectEntity}
          />
        ) : (
          <RadialMapSvg
            ref={mapRef}
            dataset={dataset}
            domain={domain}
            lens={lens}
            kevOnly={kevOnly}
            kevTechIds={kevTechIds}
            selected={selected}
            externalHighlight={externalMapHighlight}
            particlesEnabled={particlesEnabled}
            onSelect={handleSelectEntity}
          />
        )}

        {/* Corner Instrument HUD (Desktop / Tablet only) */}
        {!isMobile && (
          <>
            {/* Bottom Left: ~24px headline + max 2-line intro + compact legend */}
            <div className="pointer-events-none absolute bottom-3 left-6 z-20 max-w-[300px] lg:left-8">
              <h1
                className="text-[20px] font-semibold leading-tight tracking-tight lg:text-[24px]"
                style={{ color: 'var(--bp-ink)' }}
              >
                Adversary Kill Chain
              </h1>
              <p
                className="mt-1 hidden text-[13px] leading-snug [@media(min-width:1100px)_and_(min-height:700px)]:line-clamp-2"
                style={{ color: 'var(--bp-muted)' }}
              >
                Radial MITRE ATT&amp;CK map showing how tactics share techniques, threat groups, and software.
              </p>
              <div
                className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[10px]"
                style={{ color: 'var(--bp-muted)' }}
                aria-label="Tactic phase color key"
              >
                {TACTIC_PHASES.map((phase) => (
                  <span key={phase.id} className="inline-flex items-center gap-1">
                    <span
                      className="inline-block h-2 w-2 shrink-0"
                      style={{ backgroundColor: phase.swatch }}
                      aria-hidden="true"
                    />
                    {phase.label}
                  </span>
                ))}
              </div>
              <div
                className="mt-1 flex items-center gap-3 font-mono text-[10px]"
                style={{ color: 'var(--bp-muted)' }}
                aria-label="Evidence line style legend"
              >
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block w-4 border-t border-solid" style={{ borderColor: 'var(--bp-ink)' }} />
                  Official
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block w-4 border-t border-dashed" style={{ borderColor: 'var(--bp-accent)' }} />
                  Analyst / Inferred
                </span>
              </div>
            </div>

            {/* Bottom Right: 24px tabular live totals + Version / Status / Sync */}
            <div className="absolute right-6 bottom-3 z-20 flex flex-col items-end gap-1.5 lg:right-8">
              <div className="flex items-end gap-4 font-mono tabular-nums lg:gap-5">
                <MetricCounter label="Tactics" value={liveTotals.tactics} />
                <MetricCounter label="Techniques" value={liveTotals.techniques} />
                <MetricCounter label="Sub-tech" value={liveTotals.subTechniques} className="hidden lg:block" />
                <MetricCounter
                  label={kevOnly ? 'KEV Tech' : 'Groups'}
                  value={kevOnly ? liveTotals.kevCount : liveTotals.groups}
                  accent={kevOnly}
                />
              </div>
              <div className="flex items-center gap-2.5 font-mono text-[12px]">
                <span style={{ color: isFallback ? 'var(--bp-accent)' : 'var(--bp-muted)' }}>
                  {dataset.meta.version} · {formatSourceLabel(sourceState)} · {formatUpdatedDate(dataset.meta.updatedAt)}
                </span>
                <button
                  type="button"
                  onClick={handleSyncRefresh}
                  disabled={isSyncing}
                  aria-busy={isSyncing}
                  className="cp-transition inline-flex min-h-[44px] items-center gap-1.5 border px-3 hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)] disabled:opacity-50 lg:min-h-[28px] lg:px-2 lg:py-0.5"
                  style={{
                    borderColor: 'var(--bp-line)',
                    color: 'var(--bp-ink)',
                  }}
                >
                  <RefreshCw className={`h-3 w-3 ${isSyncing ? 'animate-spin' : ''}`} />
                  <span>{isSyncing ? 'Syncing' : 'Sync'}</span>
                </button>
              </div>
            </div>
          </>
        )}
      </main>

      {/* Right-side Detail Drawer (desktop/tablet) / Bottom Sheet (mobile) */}
      <DetailPanel
        selected={kgEntityId ? null : selected}
        dataset={dataset}
        domain={domain}
        kevTechIds={kevTechIds}
        onSelect={(ref) => handleFocusFromOverlay(ref)}
        onOpenKgEvidence={handlePickKgEntity}
        onClose={() => setSelected(null)}
      />

      {/* Bottom Centre Footer Links (safe-area aware, touch-scrollable without clipping left items) */}
      <footer
        className="bp-safe-bottom bp-safe-x bp-scroll-touch relative z-20 flex min-h-11 shrink-0 items-center justify-start gap-2 overflow-x-auto sm:justify-center sm:gap-5"
        style={{ borderTop: isMobile ? '1px solid var(--bp-line-soft)' : undefined }}
      >
        {FOOTER_LINKS.map((link) => (
          <button
            key={link.id}
            type="button"
            onClick={() => setIndexTab(link.id)}
            className="cp-transition inline-flex min-h-[44px] shrink-0 items-center px-1.5 whitespace-nowrap text-[12px] underline underline-offset-4 hover:text-[var(--bp-ink)] lg:min-h-[36px]"
            style={{ color: 'var(--bp-muted)', textDecorationColor: 'var(--bp-line)' }}
          >
            {link.label}
          </button>
        ))}
        <button
          type="button"
          onClick={() => setAboutOpen(true)}
          className="cp-transition inline-flex min-h-[44px] shrink-0 items-center px-1.5 whitespace-nowrap text-[12px] underline underline-offset-4 hover:text-[var(--bp-ink)] lg:min-h-[36px]"
          style={{ color: 'var(--bp-muted)', textDecorationColor: 'var(--bp-line)' }}
        >
          About
        </button>
      </footer>

      {/* Knowledge Graph Evidence Drawer (elevated inspection sheet) */}
      {kgEntityId && (
        <KgEntityDrawer
          entityId={kgEntityId}
          engine={kgEngine}
          methodFilter={kgMethods}
          onClose={() => setKgEntityId(null)}
          onSelectEntity={handlePickKgEntity}
          onFocusOnMap={(techExtId) => {
            setKgEntityId(null);
            handleFocusFromOverlay({ kind: 'technique', id: techExtId });
          }}
        />
      )}

      {/* Unified Knowledge Graph Search Modal ('/') */}
      <KgSearchModal
        open={findOpen}
        engine={kgEngine}
        isLoadingEngine={kgLoading}
        engineError={kgError}
        types={kgTypes}
        methods={kgMethods}
        statuses={kgStatuses}
        kevOnly={kevOnly}
        onChangeTypes={setKgTypes}
        onChangeMethods={setKgMethods}
        onChangeStatuses={setKgStatuses}
        onChangeKevOnly={setKevOnly}
        onClose={() => setFindOpen(false)}
        onPickEntity={handlePickKgEntity}
        onOpenTable={(q) => {
          setTableInitialQuery(q);
          setTableOpen(true);
        }}
      />

      {/* Top-bar Table View with Formula-Safe CSV Export */}
      <KgTableOverlay
        open={tableOpen}
        initialQuery={tableInitialQuery}
        engine={kgEngine}
        isLoadingEngine={kgLoading}
        types={kgTypes}
        methods={kgMethods}
        statuses={kgStatuses}
        kevOnly={kevOnly}
        onChangeTypes={setKgTypes}
        onChangeMethods={setKgMethods}
        onChangeStatuses={setKgStatuses}
        onChangeKevOnly={setKevOnly}
        onClose={() => setTableOpen(false)}
        onSelectEntity={handlePickKgEntity}
      />

      {/* Matrix View Overlay */}
      <MatrixOverlay
        open={matrixOpen}
        dataset={dataset}
        domain={domain}
        onClose={() => setMatrixOpen(false)}
        onSelect={(ref) => handleFocusFromOverlay(ref)}
      />

      {/* About & Display Settings Drawer */}
      <AboutDataDrawer
        open={aboutOpen}
        dataset={dataset}
        isSyncing={isSyncing}
        syncError={syncError}
        particlesEnabled={particlesEnabled}
        prefersReducedMotion={initialParticles.reduced}
        onToggleParticles={handleToggleParticles}
        onClose={() => setAboutOpen(false)}
        onSyncLive={handleSyncRefresh}
        onUploadFile={handleUploadFile}
        onExportJson={handleExportJson}
        onRestoreEmbedded={handleRestoreEmbedded}
      />

      {/* Searchable Footer Index Drawer */}
      <IndexDrawer
        activeTab={indexTab}
        dataset={dataset}
        domain={domain}
        onChangeTab={setIndexTab}
        onSelect={(ref) => handleFocusFromOverlay(ref)}
        onClose={() => setIndexTab(null)}
      />

      {/* Quiet status toast */}
      {toast && (
        <div
          role="status"
          className="fixed bottom-[calc(3.25rem+env(safe-area-inset-bottom,0px))] left-1/2 z-50 max-w-[calc(100vw-2rem)] -translate-x-1/2 border px-4 py-2 text-center font-mono text-[12px]"
          style={{
            backgroundColor: 'rgba(11, 15, 22, 0.96)',
            borderColor: 'var(--bp-line)',
            color: 'var(--bp-ink)',
          }}
        >
          {toast}
        </div>
      )}
    </div>
  );
}

function MetricCounter({
  label,
  value,
  accent,
  className = '',
}: {
  label: string;
  value: number;
  accent?: boolean;
  className?: string;
}) {
  return (
    <div className={`text-right ${className}`}>
      <div
        className="text-[20px] font-semibold leading-none lg:text-[24px]"
        style={{ color: accent ? 'var(--bp-accent)' : 'var(--bp-ink)' }}
      >
        {value}
      </div>
      <div className="mt-1 text-[12px] leading-none" style={{ color: 'var(--bp-muted)' }}>
        {label}
      </div>
    </div>
  );
}
