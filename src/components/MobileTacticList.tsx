import { ChevronRight, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { getTacticColor } from '../lib/tacticColors.ts';
import type {
  AttackMapDataset,
  MapDomain,
  MapLens,
  SelectedEntityRef,
} from '../types/attackMap.ts';

interface MobileTacticListProps {
  dataset: AttackMapDataset;
  domain: MapDomain;
  lens: MapLens;
  kevOnly: boolean;
  kevTechIds: Set<string>;
  selected: SelectedEntityRef | null;
  onSelect: (ref: SelectedEntityRef) => void;
}

/**
 * Dedicated < 768px view replacing the radial map with a searchable tactic list
 * featuring proportional horizontal bars.
 */
export function MobileTacticList({
  dataset,
  domain,
  lens,
  kevOnly,
  kevTechIds,
  selected,
  onSelect,
}: MobileTacticListProps) {
  const [query, setQuery] = useState('');

  const rows = useMemo(() => {
    const tactics = [...dataset.tactics]
      .filter((t) => t.domain === domain)
      .sort((a, b) => a.order - b.order);

    const techByTac = new Map<string, number>();
    const subByTac = new Map<string, number>();
    const kevByTac = new Map<string, number>();
    const techToTactics = new Map<string, string[]>();

    for (const tech of dataset.techniques) {
      if (!tech.domains.includes(domain)) continue;
      techToTactics.set(tech.id, tech.tacticIds);
      if (tech.parentId) continue;
      if (kevOnly && !kevTechIds.has(tech.id)) continue;
      for (const tid of tech.tacticIds) {
        techByTac.set(tid, (techByTac.get(tid) ?? 0) + 1);
        subByTac.set(tid, (subByTac.get(tid) ?? 0) + tech.subTechniqueCount);
        if (kevTechIds.has(tech.id)) {
          kevByTac.set(tid, (kevByTac.get(tid) ?? 0) + 1);
        }
      }
    }

    const lensCountByTac = new Map<string, number>();
    if (lens === 'groups') {
      for (const g of dataset.groups) {
        if (!g.domains.includes(domain)) continue;
        const hit = new Set<string>();
        g.techniqueIds.forEach((id) =>
          (techToTactics.get(id) ?? []).forEach((tacId) => hit.add(tacId))
        );
        hit.forEach((tacId) => lensCountByTac.set(tacId, (lensCountByTac.get(tacId) ?? 0) + 1));
      }
    } else if (lens === 'software') {
      for (const s of dataset.software) {
        if (!s.domains.includes(domain)) continue;
        const hit = new Set<string>();
        s.techniqueIds.forEach((id) =>
          (techToTactics.get(id) ?? []).forEach((tacId) => hit.add(tacId))
        );
        hit.forEach((tacId) => lensCountByTac.set(tacId, (lensCountByTac.get(tacId) ?? 0) + 1));
      }
    }

    const built = tactics.map((tactic) => {
      const count =
        lens === 'techniques'
          ? kevOnly
            ? kevByTac.get(tactic.id) ?? 0
            : tactic.parentTechniqueCount
          : lensCountByTac.get(tactic.id) ?? 0;
      const subs = subByTac.get(tactic.id) ?? tactic.subTechniqueCount;
      const kevCount = kevByTac.get(tactic.id) ?? 0;
      return { tactic, count, subs, kevCount };
    });

    const q = query.trim().toLowerCase();
    const filtered = q
      ? built.filter(
          (r) =>
            r.tactic.id.toLowerCase().includes(q) ||
            r.tactic.name.toLowerCase().includes(q) ||
            r.tactic.description.toLowerCase().includes(q)
        )
      : built;

    const maxCount = Math.max(1, ...filtered.map((r) => r.count));
    return { items: filtered, maxCount };
  }, [dataset, domain, lens, kevOnly, kevTechIds, query]);

  const unitLabel = lens === 'techniques' ? (kevOnly ? 'KEV' : 'tech') : lens === 'groups' ? 'groups' : 'software';

  return (
    <div className="bp-safe-x flex h-full flex-col pt-2 pb-2">
      {/* Search field (16px on mobile prevents iOS Safari auto-zoom) */}
      <div
        className="mb-3 flex min-h-[44px] items-center gap-2.5 border-b py-2"
        style={{ borderColor: 'var(--bp-line)' }}
      >
        <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--bp-muted)' }} />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter tactics by name or ID…"
          aria-label="Filter tactics"
          className="w-full bg-transparent text-[16px] sm:text-sm focus:outline-none"
          style={{ color: 'var(--bp-ink)' }}
        />
      </div>

      {/* Scrollable tactic bar list */}
      <div className="bp-scroll-touch flex-1 divide-y overflow-y-auto pb-4" style={{ borderColor: 'var(--bp-line-soft)' }}>
        {rows.items.map(({ tactic, count, subs, kevCount }) => {
          const pct = Math.max(count > 0 ? 4 : 0, Math.round((count / rows.maxCount) * 100));
          const isActive = selected?.kind === 'tactic' && selected.id === tactic.id;
          const tacColor = getTacticColor(tactic);

          return (
            <button
              key={tactic.id}
              type="button"
              onClick={() => onSelect({ kind: 'tactic', id: tactic.id })}
              className="cp-transition block min-h-[56px] w-full py-3.5 text-left focus:outline-none active:bg-white/5"
              style={{
                backgroundColor: isActive ? 'var(--bp-surface-hover)' : 'transparent',
              }}
            >
              <div className="flex items-baseline justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className="inline-block h-2 w-2 shrink-0"
                      style={{ backgroundColor: tacColor }}
                      aria-hidden="true"
                    />
                    <span
                      className="font-mono text-[12px] font-medium"
                      style={{ color: kevOnly && kevCount > 0 ? 'var(--bp-accent)' : tacColor }}
                    >
                      {tactic.id}
                    </span>
                    <span className="truncate text-[14px] font-medium" style={{ color: 'var(--bp-ink)' }}>
                      {tactic.name}
                    </span>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5 font-mono text-[12px] tabular-nums">
                  <span style={{ color: 'var(--bp-ink)' }}>{count}</span>
                  <span style={{ color: 'var(--bp-muted)' }}>{unitLabel}</span>
                  <ChevronRight className="h-3.5 w-3.5" style={{ color: 'var(--bp-muted)' }} />
                </div>
              </div>

              {/* Proportional bar */}
              <div
                className="mt-2 h-1.5 w-full overflow-hidden"
                style={{ backgroundColor: 'var(--bp-line-soft)' }}
                aria-hidden="true"
              >
                <div
                  className="cp-transition h-full"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: kevOnly ? 'var(--bp-accent)' : tacColor,
                    opacity: isActive || kevOnly ? 0.96 : 0.78,
                  }}
                />
              </div>

              <div className="mt-1.5 font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
                {subs} sub-techniques{kevCount > 0 ? ` · ${kevCount} KEV` : ''}
              </div>
            </button>
          );
        })}

        {rows.items.length === 0 && (
          <div className="py-12 text-center font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
            No tactics match “{query}”.
          </div>
        )}
      </div>
    </div>
  );
}
