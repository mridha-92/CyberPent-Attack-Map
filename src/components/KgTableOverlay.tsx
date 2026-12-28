import { Download, Search, SlidersHorizontal, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { ENTITY_TYPE_LABELS, FILTERABLE_ENTITY_TYPES } from '../lib/kgClient.ts';
import { exportEntitiesToCsv, type KnowledgeGraphQueryEngine } from '../lib/knowledgeGraphQuery.ts';
import type { EntityStatus, EntityType, EvidenceMethod } from '../types/knowledgeGraph.ts';

interface KgTableOverlayProps {
  open: boolean;
  initialQuery?: string;
  engine: KnowledgeGraphQueryEngine | null;
  isLoadingEngine: boolean;
  types: EntityType[];
  methods: EvidenceMethod[];
  statuses: EntityStatus[];
  kevOnly: boolean;
  onChangeTypes: (next: EntityType[]) => void;
  onChangeMethods: (next: EvidenceMethod[]) => void;
  onChangeStatuses: (next: EntityStatus[]) => void;
  onChangeKevOnly: (next: boolean) => void;
  onClose: () => void;
  onSelectEntity: (entityId: string) => void;
}

function toggleValue<T>(list: T[], val: T): T[] {
  return list.includes(val) ? list.filter((x) => x !== val) : [...list, val];
}

export function KgTableOverlay({
  open,
  initialQuery = '',
  engine,
  isLoadingEngine,
  types,
  methods,
  statuses,
  kevOnly,
  onChangeTypes,
  onChangeMethods,
  onChangeStatuses,
  onChangeKevOnly,
  onClose,
  onSelectEntity,
}: KgTableOverlayProps) {
  const [query, setQuery] = useState(initialQuery);
  const [page, setPage] = useState(1);
  const [filtersExpanded, setFiltersExpanded] = useState(false);
  const activeFilterCount = types.length + methods.length + statuses.length + (kevOnly ? 1 : 0);

  useEffect(() => {
    if (open && initialQuery) setQuery(initialQuery);
  }, [open, initialQuery]);

  useEffect(() => {
    setPage(1);
  }, [query, types, methods, statuses, kevOnly]);

  const result = useMemo(() => {
    if (!engine) return null;
    return engine.search({
      q: query,
      types,
      methods,
      status: statuses,
      kevOnly,
      page,
      limit: 50,
    });
  }, [engine, query, types, methods, statuses, kevOnly, page]);

  if (!open) return null;

  const handleExportCsv = () => {
    if (!engine) return;
    const rows = [];
    for (let p = 1; p <= 10; p++) {
      const batch = engine.search({
        q: query,
        types,
        methods,
        status: statuses,
        kevOnly,
        page: p,
        limit: 100,
      });
      rows.push(...batch.items.map((m) => m.entity));
      if (p >= batch.total_pages) break;
    }
    const csv = exportEntitiesToCsv(rows);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cyberpent-knowledge-graph.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div
      className="bp-safe-top bp-safe-bottom fixed inset-0 z-40 flex flex-col border"
      style={{
        backgroundColor: 'rgba(11, 15, 22, 0.99)',
        borderColor: 'var(--bp-line)',
      }}
      role="dialog"
      aria-modal="true"
      aria-label="Knowledge Graph Table View"
    >
      {/* Header */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3 sm:px-6"
        style={{ borderColor: 'var(--bp-line)' }}
      >
        <div className="min-w-0">
          <h2 className="text-[16px] font-semibold" style={{ color: 'var(--bp-ink)' }}>
            Knowledge Graph Table
          </h2>
          <p className="font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
            {result
              ? `${result.total.toLocaleString()} public approved records`
              : 'Loading static knowledge graph shards…'}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!engine || !result || result.total === 0}
            onClick={handleExportCsv}
            className="inline-flex h-11 items-center gap-1.5 border px-3 font-mono text-[12px] hover:border-[var(--bp-accent)] disabled:opacity-40"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
          >
            <Download className="h-4 w-4" />
            <span className="hidden sm:inline">Export CSV</span>
            <span className="sm:hidden">CSV</span>
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close table view"
            className="inline-flex h-11 w-11 items-center justify-center border hover:border-[var(--bp-line-hover)]"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Filters (collapsible chips on mobile so cards sit above the fold) */}
      <div
        className="space-y-2 border-b px-4 py-2.5 sm:px-6"
        style={{ borderColor: 'var(--bp-line-soft)', backgroundColor: 'rgba(15, 21, 32, 0.55)' }}
      >
        <div className="flex items-center gap-2">
          <div className="relative min-w-0 flex-1">
            <Search className="pointer-events-none absolute top-3 left-2.5 h-4 w-4" style={{ color: 'var(--bp-muted)' }} />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by ID, name, or alias…"
              className="h-11 w-full border bg-transparent pr-3 pl-9 text-[16px] sm:text-[13px] focus:outline-none"
              style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
            />
          </div>
          <button
            type="button"
            onClick={() => setFiltersExpanded((prev) => !prev)}
            aria-expanded={filtersExpanded}
            className="inline-flex h-11 min-w-[44px] shrink-0 items-center justify-center gap-1.5 border px-3 font-mono text-[12px] sm:hidden"
            style={{
              borderColor: activeFilterCount > 0 || filtersExpanded ? 'var(--bp-accent)' : 'var(--bp-line)',
              color: activeFilterCount > 0 || filtersExpanded ? 'var(--bp-accent)' : 'var(--bp-ink)',
            }}
          >
            <SlidersHorizontal className="h-4 w-4" />
            <span>{activeFilterCount > 0 ? activeFilterCount : 'Filter'}</span>
          </button>
        </div>

        <div className={`${filtersExpanded ? 'block' : 'hidden'} space-y-2 sm:block`}>
          <div className="flex flex-wrap items-center gap-1.5">

          {(['official', 'analyst', 'inferred'] as EvidenceMethod[]).map((m) => {
            const active = methods.includes(m);
            return (
              <button
                key={m}
                type="button"
                aria-pressed={active}
                onClick={() => onChangeMethods(toggleValue(methods, m))}
                className="inline-flex h-11 items-center border px-3 font-mono text-[11px] capitalize sm:h-8 sm:px-2"
                style={{
                  borderColor: active ? 'var(--bp-accent)' : 'var(--bp-line)',
                  borderStyle: m === 'official' ? 'solid' : 'dashed',
                  backgroundColor: active ? 'var(--bp-accent-soft)' : 'transparent',
                  color: active ? 'var(--bp-accent)' : 'var(--bp-muted)',
                }}
              >
                {m}
              </button>
            );
          })}

          {(['active', 'deprecated', 'revoked'] as EntityStatus[]).map((s) => {
            const active = statuses.includes(s);
            return (
              <button
                key={s}
                type="button"
                aria-pressed={active}
                onClick={() => onChangeStatuses(toggleValue(statuses, s))}
                className="inline-flex h-11 items-center border px-3 font-mono text-[11px] capitalize sm:h-8 sm:px-2"
                style={{
                  borderColor: active ? 'var(--bp-accent)' : 'var(--bp-line)',
                  backgroundColor: active ? 'var(--bp-accent-soft)' : 'transparent',
                  color: active ? 'var(--bp-accent)' : 'var(--bp-muted)',
                }}
              >
                {s}
              </button>
            );
          })}

          <button
            type="button"
            aria-pressed={kevOnly}
            onClick={() => onChangeKevOnly(!kevOnly)}
            className="inline-flex h-11 items-center border px-3 font-mono text-[11px] sm:h-8 sm:px-2.5"
            style={{
              borderColor: kevOnly ? 'var(--bp-accent)' : 'var(--bp-line)',
              backgroundColor: kevOnly ? 'var(--bp-accent-soft)' : 'transparent',
              color: kevOnly ? 'var(--bp-accent)' : 'var(--bp-muted)',
            }}
          >
            KEV Only
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          {FILTERABLE_ENTITY_TYPES.map((t) => {
            const active = types.includes(t);
            return (
              <button
                key={t}
                type="button"
                aria-pressed={active}
                onClick={() => onChangeTypes(toggleValue(types, t))}
                className="inline-flex min-h-[44px] items-center border px-2.5 sm:min-h-[28px] sm:px-1.5 sm:py-0.5"
                style={{
                  borderColor: active ? 'var(--bp-ink)' : 'var(--bp-line-soft)',
                  backgroundColor: active ? 'var(--bp-ink)' : 'transparent',
                  color: active ? 'var(--bp-ink-dark)' : 'var(--bp-muted)',
                }}
              >
                {ENTITY_TYPE_LABELS[t] ?? t}
              </button>
            );
          })}
        </div>
        </div>
      </div>

      {/* Table Body (>=768px grid) / Stacked Card Rows (<768px) */}
      <div className="bp-scroll-touch min-h-0 flex-1 overflow-auto px-4 py-3 sm:px-6">
        {isLoadingEngine || !engine ? (
          <div className="py-12 text-center font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
            Loading compact knowledge graph index…
          </div>
        ) : (
          <>
            {/* Mobile Card Rows (< 768px) */}
            <div className="space-y-2 md:hidden">
              {(result?.items ?? []).map(({ entity }) => {
                const isOfficial = entity.methods.includes('official');
                return (
                  <button
                    key={entity.id}
                    type="button"
                    onClick={() => {
                      onSelectEntity(entity.id);
                      onClose();
                    }}
                    className="block w-full border p-3 text-left transition-colors active:bg-white/5"
                    style={{
                      borderColor: 'var(--bp-line-soft)',
                      borderStyle: isOfficial ? 'solid' : 'dashed',
                      backgroundColor: 'rgba(14, 19, 28, 0.72)',
                    }}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="font-semibold" style={{ color: 'var(--bp-accent)' }}>
                          {entity.external_id}
                        </span>
                        <span className="uppercase" style={{ color: 'var(--bp-muted)' }}>
                          {ENTITY_TYPE_LABELS[entity.type] ?? entity.type}
                        </span>
                      </div>
                      {entity.kev && (
                        <span
                          className="shrink-0 border px-1.5 py-0.5 text-[10px]"
                          style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
                        >
                          KEV
                        </span>
                      )}
                    </div>
                    <div className="mt-1 text-[14px] font-medium leading-snug" style={{ color: 'var(--bp-ink)' }}>
                      {entity.name}
                    </div>
                    {entity.aliases.length > 0 && (
                      <div className="mt-1 truncate font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                        Aliases: {entity.aliases.map((a) => a.alias).join(', ')}
                      </div>
                    )}
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                      <span className="capitalize">
                        {entity.status} · {entity.rel_count} links
                        {entity.epss_score !== null ? ` · EPSS ${entity.epss_score.toFixed(3)}` : ''}
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className="inline-block w-4 border-t"
                          style={{
                            borderColor: isOfficial ? 'var(--bp-ink)' : 'var(--bp-accent)',
                            borderTopStyle: isOfficial ? 'solid' : 'dashed',
                          }}
                        />
                        {entity.methods.join(', ') || '—'}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Desktop / Tablet Table Grid (>= 768px) */}
            <table className="hidden w-full border-collapse text-left text-[12px] md:table">
              <thead>
                <tr
                  className="border-b font-mono text-[11px] uppercase tracking-wider"
                  style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
                >
                  <th className="py-2 pr-3">ID</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="hidden py-2 pr-3 lg:table-cell">Aliases</th>
                  <th className="py-2 pr-3 text-right">EPSS</th>
                  <th className="py-2 pr-3 text-right">Links</th>
                  <th className="py-2">Reliability</th>
                </tr>
              </thead>
              <tbody>
                {(result?.items ?? []).map(({ entity }) => {
                  const isOfficial = entity.methods.includes('official');
                  return (
                    <tr
                      key={entity.id}
                      onClick={() => {
                        onSelectEntity(entity.id);
                        onClose();
                      }}
                      className="cursor-pointer border-b hover:bg-white/5"
                      style={{ borderColor: 'var(--bp-line-soft)' }}
                    >
                      <td className="py-2.5 pr-3 font-mono whitespace-nowrap" style={{ color: 'var(--bp-accent)' }}>
                        {entity.external_id}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap" style={{ color: 'var(--bp-muted)' }}>
                        {ENTITY_TYPE_LABELS[entity.type] ?? entity.type}
                      </td>
                      <td className="max-w-[320px] truncate py-2.5 pr-3" style={{ color: 'var(--bp-ink)' }}>
                        {entity.name}
                        {entity.kev && (
                          <span
                            className="ml-2 border px-1 font-mono text-[10px]"
                            style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
                          >
                            KEV
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] capitalize" style={{ color: 'var(--bp-muted)' }}>
                        {entity.status}
                      </td>
                      <td className="hidden max-w-[200px] truncate py-2.5 pr-3 font-mono text-[11px] lg:table-cell" style={{ color: 'var(--bp-muted)' }}>
                        {entity.aliases.map((a) => a.alias).join(', ') || '—'}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums" style={{ color: 'var(--bp-ink)' }}>
                        {entity.epss_score !== null ? entity.epss_score.toFixed(4) : '—'}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums" style={{ color: 'var(--bp-ink)' }}>
                        {entity.rel_count}
                      </td>
                      <td className="py-2.5 font-mono text-[11px] whitespace-nowrap" style={{ color: 'var(--bp-muted)' }}>
                        <span
                          className="mr-1.5 inline-block w-4 border-t align-middle"
                          style={{
                            borderColor: isOfficial ? 'var(--bp-ink)' : 'var(--bp-accent)',
                            borderTopStyle: isOfficial ? 'solid' : 'dashed',
                          }}
                        />
                        {entity.methods.join(', ') || '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </>
        )}
      </div>

      {/* Pagination Footer (44px touch targets) */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2.5 font-mono text-[11px] sm:px-6"
        style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
      >
        <div className="flex items-center gap-3">
          <span>
            Page {result?.page ?? 1} / {Math.max(1, result?.total_pages ?? 1)}
          </span>
          <span className="hidden items-center gap-1.5 sm:inline-flex">
            <span className="inline-block w-4 border-t border-solid" style={{ borderColor: 'var(--bp-ink)' }} /> Official
            <span className="ml-1 inline-block w-4 border-t border-dashed" style={{ borderColor: 'var(--bp-accent)' }} /> Analyst/Inferred
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!result || page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            className="inline-flex h-11 min-w-[76px] items-center justify-center border px-3 disabled:opacity-40"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
          >
            Prev
          </button>
          <button
            type="button"
            disabled={!result || page >= result.total_pages}
            onClick={() => setPage((p) => p + 1)}
            className="inline-flex h-11 min-w-[76px] items-center justify-center border px-3 disabled:opacity-40"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
