import { X } from 'lucide-react';
import { useMemo } from 'react';
import type { AttackMapDataset, MapDomain, SelectedEntityRef } from '../types/attackMap.ts';

interface MatrixOverlayProps {
  open: boolean;
  dataset: AttackMapDataset;
  domain: MapDomain;
  onClose: () => void;
  onSelect: (ref: SelectedEntityRef) => void;
}

export function MatrixOverlay({ open, dataset, domain, onClose, onSelect }: MatrixOverlayProps) {
  const columns = useMemo(() => {
    const tactics = [...dataset.tactics]
      .filter((t) => t.domain === domain)
      .sort((a, b) => a.order - b.order);

    return tactics.map((tac) => {
      const parents = dataset.techniques.filter(
        (t) => !t.parentId && t.tacticIds.includes(tac.id)
      );
      const rows = parents.map((p) => ({
        parent: p,
        subs: dataset.techniques.filter((s) => s.parentId === p.id),
      }));
      return { tactic: tac, rows };
    });
  }, [dataset, domain]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex flex-col"
      style={{ backgroundColor: 'rgba(8, 12, 18, 0.97)', backdropFilter: 'blur(6px)' }}
      role="dialog"
      aria-modal="true"
      aria-label="MITRE ATT&CK Matrix View"
    >
      <div
        className="bp-safe-top flex shrink-0 items-center justify-between border-b px-4 py-3 sm:px-6 sm:py-4"
        style={{ borderColor: 'var(--bp-line)' }}
      >
        <div className="min-w-0">
          <div className="font-mono text-[11px] uppercase tracking-[0.14em]" style={{ color: 'var(--bp-muted)' }}>
            Matrix View · {domain.toUpperCase()}
          </div>
          <h2 className="mt-0.5 truncate text-base font-semibold sm:text-lg" style={{ color: 'var(--bp-ink)' }}>
            {columns.length} Tactics × Technique Hierarchy
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="inline-flex h-11 min-w-[44px] shrink-0 items-center justify-center gap-1.5 border px-3.5 font-mono text-[12px] transition-colors hover:border-[var(--bp-line-hover)]"
          style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
        >
          <X className="h-4 w-4" />
          <span className="hidden sm:inline">Close</span>
        </button>
      </div>

      <div className="bp-scroll-touch bp-safe-bottom flex-1 snap-x snap-mandatory overflow-auto p-4 sm:p-6">
        <div className="flex min-w-max items-start gap-3">
          {columns.map(({ tactic, rows }) => (
            <div key={tactic.id} className="w-[78vw] max-w-[260px] shrink-0 snap-start sm:w-52">
              <button
                type="button"
                onClick={() => {
                  onSelect({ kind: 'tactic', id: tactic.id });
                  onClose();
                }}
                className="sticky top-0 z-10 mb-2.5 block min-h-[44px] w-full border-b pb-2 pt-1 text-left transition-colors hover:opacity-80"
                style={{ borderColor: 'var(--bp-line)', backgroundColor: 'rgba(8, 12, 18, 0.96)' }}
              >
                <div className="font-mono text-[11px]" style={{ color: 'var(--bp-accent)' }}>
                  {tactic.id} · {tactic.totalCatalogCount ?? rows.length}
                </div>
                <div className="mt-0.5 truncate text-xs font-semibold" style={{ color: 'var(--bp-ink)' }}>
                  {tactic.name}
                </div>
              </button>

              <div className="space-y-1.5">
                {rows.map(({ parent, subs }) => (
                  <div key={parent.id} className="border" style={{ borderColor: 'var(--bp-line-soft)', backgroundColor: 'var(--bp-surface)' }}>
                    <button
                      type="button"
                      onClick={() => {
                        onSelect({ kind: 'technique', id: parent.id });
                        onClose();
                      }}
                      className="block min-h-[44px] w-full px-3 py-2 text-left transition-colors hover:bg-[var(--bp-surface-hover)] active:bg-white/5"
                    >
                      <div className="font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                        {parent.id}
                      </div>
                      <div className="mt-0.5 text-[12px] leading-snug" style={{ color: 'var(--bp-ink)' }}>
                        {parent.name}
                      </div>
                    </button>
                    {subs.length > 0 && (
                      <div className="space-y-0.5 border-t px-2.5 py-1.5" style={{ borderColor: 'var(--bp-line-soft)' }}>
                        {subs.map((sub) => (
                          <button
                            key={sub.id}
                            type="button"
                            onClick={() => {
                              onSelect({ kind: 'technique', id: sub.id });
                              onClose();
                            }}
                            className="flex min-h-[36px] w-full items-center truncate text-left font-mono text-[11px] transition-colors hover:underline active:bg-white/5"
                            style={{ color: 'var(--bp-muted)' }}
                          >
                            {sub.id} {sub.name}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
                {rows.length === 0 && (
                  <div className="px-2 py-4 font-mono text-[10px]" style={{ color: 'var(--bp-muted)' }}>
                    No techniques mapped
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
