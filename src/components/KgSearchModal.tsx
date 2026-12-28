import { AlertTriangle, ChevronRight, Search, SlidersHorizontal, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { ENTITY_TYPE_LABELS, FILTERABLE_ENTITY_TYPES } from '../lib/kgClient.ts';
import type { KnowledgeGraphQueryEngine } from '../lib/knowledgeGraphQuery.ts';
import type { EntityStatus, EntityType, EvidenceMethod } from '../types/knowledgeGraph.ts';
import type { KgSearchMatch } from '../types/kgQuery.ts';

interface KgSearchModalProps {
  open: boolean;
  engine: KnowledgeGraphQueryEngine | null;
  isLoadingEngine: boolean;
  engineError: string | null;
  types: EntityType[];
  methods: EvidenceMethod[];
  statuses: EntityStatus[];
  kevOnly: boolean;
  onChangeTypes: (next: EntityType[]) => void;
  onChangeMethods: (next: EvidenceMethod[]) => void;
  onChangeStatuses: (next: EntityStatus[]) => void;
  onChangeKevOnly: (next: boolean) => void;
  onClose: () => void;
  onPickEntity: (entityId: string) => void;
  onOpenTable: (query: string) => void;
}

const METHOD_OPTIONS: Array<{ id: EvidenceMethod; label: string }> = [
  { id: 'official', label: 'Official' },
  { id: 'analyst', label: 'Analyst' },
  { id: 'inferred', label: 'Inferred' },
];

const STATUS_OPTIONS: Array<{ id: EntityStatus; label: string }> = [
  { id: 'active', label: 'Active' },
  { id: 'deprecated', label: 'Deprecated' },
  { id: 'revoked', label: 'Revoked' },
];

function toggleValue<T>(list: T[], val: T): T[] {
  return list.includes(val) ? list.filter((x) => x !== val) : [...list, val];
}

export function KgSearchModal({
  open,
  engine,
  isLoadingEngine,
  engineError,
  types,
  methods,
  statuses,
  kevOnly,
  onChangeTypes,
  onChangeMethods,
  onChangeStatuses,
  onChangeKevOnly,
  onClose,
  onPickEntity,
  onOpenTable,
}: KgSearchModalProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const [filtersExpanded, setFiltersExpanded] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const activeFilterCount = types.length + methods.length + statuses.length + (kevOnly ? 1 : 0);

  useEffect(() => {
    if (!open) return;
    setActiveIndex(0);
    window.setTimeout(() => inputRef.current?.focus(), 30);
  }, [open]);

  const result = useMemo(() => {
    if (!engine) return null;
    return engine.search({
      q: query,
      types,
      methods,
      status: statuses,
      kevOnly,
      page: 1,
      limit: 60,
    });
  }, [engine, query, types, methods, statuses, kevOnly]);

  const flatItems = result?.items ?? [];

  useEffect(() => {
    setActiveIndex(0);
  }, [query, types, methods, statuses, kevOnly]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown' && flatItems.length > 0) {
        e.preventDefault();
        setActiveIndex((idx) => (idx + 1) % flatItems.length);
      } else if (e.key === 'ArrowUp' && flatItems.length > 0) {
        e.preventDefault();
        setActiveIndex((idx) => (idx - 1 + flatItems.length) % flatItems.length);
      } else if (e.key === 'Enter' && flatItems[activeIndex]) {
        e.preventDefault();
        onPickEntity(flatItems[activeIndex].entity.id);
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, flatItems, activeIndex, onPickEntity, onClose]);

  if (!open) return null;

  const groupedEntries = Object.entries(result?.grouped ?? {}) as Array<[EntityType, KgSearchMatch[]]>;
  let runningIdx = 0;

  return (
    <div
      className="fixed inset-0 z-40 flex items-stretch justify-center sm:items-start sm:px-6 sm:pt-16 sm:pb-6"
      style={{ backgroundColor: 'rgba(6, 9, 14, 0.78)' }}
      role="dialog"
      aria-modal="true"
      aria-label="Search security knowledge graph"
      onClick={onClose}
    >
      <div
        className="bp-safe-top bp-safe-bottom flex h-dvh w-full max-w-3xl flex-col sm:h-auto sm:max-h-[82dvh] sm:border"
        style={{
          backgroundColor: 'rgba(11, 15, 22, 0.98)',
          borderColor: 'var(--bp-line-hover)',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Search Input Header */}
        <div
          className="flex items-center gap-2 border-b px-3 py-2 sm:gap-3 sm:px-4 sm:py-3"
          style={{ borderColor: 'var(--bp-line)' }}
        >
          <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--bp-accent)' }} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search ID, name, or alias (Log4Shell, G0016, T1190)…"
            className="min-h-[44px] w-full bg-transparent text-[16px] sm:min-h-0 sm:text-[14px] focus:outline-none"
            style={{ color: 'var(--bp-ink)' }}
          />
          <button
            type="button"
            onClick={() => setFiltersExpanded((prev) => !prev)}
            aria-expanded={filtersExpanded}
            aria-label="Toggle search filters"
            className="inline-flex h-11 min-w-[44px] shrink-0 items-center justify-center gap-1 border px-2 font-mono text-[11px] sm:hidden"
            style={{
              borderColor: activeFilterCount > 0 || filtersExpanded ? 'var(--bp-accent)' : 'var(--bp-line)',
              color: activeFilterCount > 0 || filtersExpanded ? 'var(--bp-accent)' : 'var(--bp-muted)',
            }}
          >
            <SlidersHorizontal className="h-4 w-4" />
            {activeFilterCount > 0 && <span>{activeFilterCount}</span>}
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center border hover:border-[var(--bp-line-hover)] sm:h-9 sm:w-9"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Compact Filter Bar (collapsible on mobile, always shown on >=640px) */}
        <div
          className={`${filtersExpanded ? 'block' : 'hidden'} space-y-2 border-b px-4 py-2.5 font-mono text-[11px] sm:block`}
          style={{ borderColor: 'var(--bp-line-soft)', backgroundColor: 'rgba(15, 21, 32, 0.6)' }}
        >
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 uppercase tracking-wider" style={{ color: 'var(--bp-muted)' }}>
              Method:
            </span>
            {METHOD_OPTIONS.map((opt) => {
              const active = methods.includes(opt.id);
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onChangeMethods(toggleValue(methods, opt.id))}
                  className="border px-2 py-0.5 transition-colors"
                  style={{
                    borderColor: active ? 'var(--bp-accent)' : 'var(--bp-line)',
                    borderStyle: opt.id === 'official' ? 'solid' : 'dashed',
                    backgroundColor: active ? 'var(--bp-accent-soft)' : 'transparent',
                    color: active ? 'var(--bp-accent)' : 'var(--bp-muted)',
                  }}
                >
                  {opt.label}
                </button>
              );
            })}

            <span className="ml-2 mr-1 uppercase tracking-wider" style={{ color: 'var(--bp-muted)' }}>
              Status:
            </span>
            {STATUS_OPTIONS.map((opt) => {
              const active = statuses.includes(opt.id);
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onChangeStatuses(toggleValue(statuses, opt.id))}
                  className="border px-2 py-0.5"
                  style={{
                    borderColor: active ? 'var(--bp-accent)' : 'var(--bp-line)',
                    backgroundColor: active ? 'var(--bp-accent-soft)' : 'transparent',
                    color: active ? 'var(--bp-accent)' : 'var(--bp-muted)',
                  }}
                >
                  {opt.label}
                </button>
              );
            })}

            <button
              type="button"
              aria-pressed={kevOnly}
              onClick={() => onChangeKevOnly(!kevOnly)}
              className="ml-auto border px-2 py-0.5"
              style={{
                borderColor: kevOnly ? 'var(--bp-accent)' : 'var(--bp-line)',
                backgroundColor: kevOnly ? 'var(--bp-accent-soft)' : 'transparent',
                color: kevOnly ? 'var(--bp-accent)' : 'var(--bp-muted)',
              }}
            >
              KEV Only
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1">
            <span className="mr-1 uppercase tracking-wider" style={{ color: 'var(--bp-muted)' }}>
              Type:
            </span>
            {FILTERABLE_ENTITY_TYPES.map((t) => {
              const active = types.includes(t);
              return (
                <button
                  key={t}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onChangeTypes(toggleValue(types, t))}
                  className="border px-1.5 py-0.5"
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
            {(types.length > 0 || methods.length > 0 || statuses.length > 0 || kevOnly) && (
              <button
                type="button"
                onClick={() => {
                  onChangeTypes([]);
                  onChangeMethods([]);
                  onChangeStatuses([]);
                  onChangeKevOnly(false);
                }}
                className="ml-1 underline underline-offset-2"
                style={{ color: 'var(--bp-accent)' }}
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Alias Collision Warning */}
        {result && result.collision_aliases.length > 0 && (
          <div
            className="flex items-start gap-2 border-b px-4 py-2 text-[12px]"
            style={{
              borderColor: 'var(--bp-line-soft)',
              backgroundColor: 'rgba(255, 179, 71, 0.08)',
              color: 'var(--bp-accent)',
            }}
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              Alias collision detected for{' '}
              <strong>{result.collision_aliases.map((c) => `"${c.normalized_alias}"`).join(', ')}</strong> — showing all
              distinct matching records with sources (never auto-merged).
            </span>
          </div>
        )}

        {/* Grouped Results */}
        <div className="bp-scroll-touch min-h-0 flex-1 overflow-y-auto px-2 py-2">
          {engineError ? (
            <div className="px-4 py-8 text-center font-mono text-[12px]" style={{ color: 'var(--bp-accent)' }}>
              {engineError}
            </div>
          ) : isLoadingEngine || !engine ? (
            <div className="px-4 py-8 text-center font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
              Loading knowledge graph index…
            </div>
          ) : groupedEntries.length === 0 ? (
            <div className="px-4 py-8 text-center text-[13px]" style={{ color: 'var(--bp-muted)' }}>
              No matching entities found for the active filters.
            </div>
          ) : (
            <div className="space-y-3">
              {groupedEntries.map(([entityType, items]) => (
                <div key={entityType}>
                  <div
                    className="flex items-center justify-between px-2 pb-1 font-mono text-[11px] uppercase tracking-wider"
                    style={{ color: 'var(--bp-muted)' }}
                  >
                    <span>{ENTITY_TYPE_LABELS[entityType] ?? entityType}</span>
                    <span>{items.length}</span>
                  </div>
                  <div className="space-y-0.5">
                    {items.map((match) => {
                      const idx = runningIdx++;
                      const isActive = idx === activeIndex;
                      const isOfficialOnly = match.entity.methods.includes('official');
                      return (
                        <button
                          key={match.entity.id}
                          type="button"
                          onMouseEnter={() => setActiveIndex(idx)}
                          onClick={() => {
                            onPickEntity(match.entity.id);
                            onClose();
                          }}
                          className="flex min-h-[48px] w-full items-center justify-between gap-3 border px-3 py-2.5 text-left transition-colors active:bg-white/5"
                          style={{
                            borderColor: isActive ? 'var(--bp-accent)' : 'transparent',
                            backgroundColor: isActive ? 'rgba(255, 179, 71, 0.08)' : 'transparent',
                          }}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-[12px] font-semibold" style={{ color: 'var(--bp-accent)' }}>
                                {match.entity.external_id}
                              </span>
                              <span className="truncate text-[13px]" style={{ color: 'var(--bp-ink)' }}>
                                {match.entity.name}
                              </span>
                              {match.entity.status !== 'active' && (
                                <span
                                  className="border border-dashed px-1 font-mono text-[10px] uppercase"
                                  style={{ borderColor: 'var(--bp-muted)', color: 'var(--bp-muted)' }}
                                >
                                  {match.entity.status}
                                </span>
                              )}
                              {match.entity.kev && (
                                <span
                                  className="border px-1 font-mono text-[10px] uppercase"
                                  style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
                                >
                                  KEV
                                </span>
                              )}
                            </div>
                            {match.matched_aliases.length > 0 && (
                              <div className="mt-0.5 truncate font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                                Alias:{' '}
                                {match.matched_aliases
                                  .map((a) => `${a.alias} (${a.source})`)
                                  .join(' · ')}
                              </div>
                            )}
                          </div>
                          <div className="flex shrink-0 items-center gap-2 font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                            <span
                              className="inline-block w-5 border-t"
                              style={{
                                borderColor: isOfficialOnly ? 'var(--bp-ink)' : 'var(--bp-accent)',
                                borderTopStyle: isOfficialOnly ? 'solid' : 'dashed',
                              }}
                              title={isOfficialOnly ? 'Official evidence' : 'Analyst / inferred evidence'}
                            />
                            <span>{match.entity.rel_count}</span>
                            <ChevronRight className="h-3.5 w-3.5" />
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Footer */}
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2 font-mono text-[11px]"
          style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
        >
          <div className="flex items-center gap-3">
            <span>
              {result ? `${result.total.toLocaleString()} matches${result.capped ? ' (showing top 60)' : ''}` : 'Approved public records'}
            </span>
            <span className="hidden items-center gap-1.5 sm:inline-flex">
              <span className="inline-block w-4 border-t border-solid" style={{ borderColor: 'var(--bp-ink)' }} /> Official
              <span className="ml-1 inline-block w-4 border-t border-dashed" style={{ borderColor: 'var(--bp-accent)' }} /> Analyst/Inferred
            </span>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => {
                onOpenTable(query);
                onClose();
              }}
              className="underline underline-offset-2 hover:text-[var(--bp-ink)]"
              style={{ color: 'var(--bp-ink)' }}
            >
              Open in Table View
            </button>
            <span className="hidden sm:inline">↑↓ Navigate · Enter Select · Esc Close</span>
          </div>
        </div>
      </div>
    </div>
  );
}
