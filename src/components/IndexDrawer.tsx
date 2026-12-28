import { Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type {
  AttackMapDataset,
  FooterIndexTab,
  MapDomain,
  SelectedEntityRef,
} from '../types/attackMap.ts';

interface IndexDrawerProps {
  activeTab: FooterIndexTab | null;
  dataset: AttackMapDataset;
  domain: MapDomain;
  onChangeTab: (tab: FooterIndexTab) => void;
  onSelect: (ref: SelectedEntityRef) => void;
  onClose: () => void;
}

const TABS: Array<{ id: FooterIndexTab; label: string }> = [
  { id: 'tactics', label: 'Tactics' },
  { id: 'techniques', label: 'Techniques' },
  { id: 'groups', label: 'Groups' },
  { id: 'software', label: 'Software' },
  { id: 'mitigations', label: 'Mitigations' },
];

function tabKindColor(kind: string): string {
  if (kind === 'group' || kind === 'groups') return 'var(--bp-group)';
  if (kind === 'software') return 'var(--bp-software)';
  if (kind === 'mitigation' || kind === 'mitigations') return 'var(--bp-mitigation)';
  return 'var(--bp-accent)';
}

export function IndexDrawer({
  activeTab,
  dataset,
  domain,
  onChangeTab,
  onSelect,
  onClose,
}: IndexDrawerProps) {
  const [filter, setFilter] = useState('');

  const items = useMemo(() => {
    if (!activeTab) return [];
    const q = filter.trim().toLowerCase();
    let list: Array<{ id: string; kind: SelectedEntityRef['kind']; name: string; meta: string }> = [];

    if (activeTab === 'tactics') {
      list = dataset.tactics
        .filter((t) => t.domain === domain)
        .map((t) => ({ id: t.id, kind: 'tactic', name: t.name, meta: `${t.parentTechniqueCount ?? t.totalCatalogCount ?? 0} tech` }));
    } else if (activeTab === 'techniques') {
      list = dataset.techniques
        .filter((t) => t.domains.includes(domain))
        .map((t) => ({
          id: t.id,
          kind: 'technique',
          name: t.name,
          meta: t.parentId ? `Sub of ${t.parentId}` : t.platforms[0] ?? 'Technique',
        }));
    } else if (activeTab === 'groups') {
      list = dataset.groups
        .filter((g) => g.domains.includes(domain))
        .map((g) => ({ id: g.id, kind: 'group', name: g.name, meta: g.aliases[0] ?? `${g.techniqueIds.length} tech` }));
    } else if (activeTab === 'software') {
      list = dataset.software
        .filter((s) => s.domains.includes(domain))
        .map((s) => ({ id: s.id, kind: 'software', name: s.name, meta: s.kind }));
    } else {
      list = dataset.mitigations
        .filter((m) => m.domains.includes(domain))
        .map((m) => ({ id: m.id, kind: 'mitigation', name: m.name, meta: `${m.techniqueIds.length} tech` }));
    }

    if (!q) return list;
    return list.filter(
      (it) =>
        it.id.toLowerCase().includes(q) ||
        it.name.toLowerCase().includes(q) ||
        it.meta.toLowerCase().includes(q)
    );
  }, [activeTab, dataset, domain, filter]);

  if (!activeTab) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end md:items-stretch md:justify-end"
      style={{ backgroundColor: 'rgba(8, 12, 18, 0.72)', backdropFilter: 'blur(4px)' }}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Entity index drawer"
    >
      <aside
        className="bp-safe-bottom flex max-h-[82dvh] w-full flex-col border-t md:h-full md:max-h-none md:max-w-[400px] md:border-t-0 md:border-l"
        style={{ backgroundColor: 'var(--bp-surface)', borderColor: 'var(--bp-line)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex justify-center pt-2 md:hidden" aria-hidden="true">
          <div className="h-1 w-10" style={{ backgroundColor: 'var(--bp-line-hover)' }} />
        </div>
        <div className="flex items-center justify-between border-b px-5 py-2.5" style={{ borderColor: 'var(--bp-line)' }}>
          <div className="font-mono text-[12px] uppercase tracking-[0.12em]" style={{ color: 'var(--bp-muted)' }}>
            {domain.toUpperCase()} Index · {items.length}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close index"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center border"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="bp-scroll-touch flex items-center gap-2 overflow-x-auto border-b px-4 py-1.5" style={{ borderColor: 'var(--bp-line-soft)' }}>
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                onChangeTab(t.id);
                setFilter('');
              }}
              className={`inline-flex min-h-[40px] shrink-0 items-center whitespace-nowrap px-2 text-xs transition-colors ${activeTab === t.id ? 'underline underline-offset-4 font-semibold' : ''}`}
              style={{
                color: activeTab === t.id ? 'var(--bp-ink)' : 'var(--bp-muted)',
                textDecorationColor: activeTab === t.id ? tabKindColor(t.id) : undefined,
              }}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="flex min-h-[44px] items-center gap-2 border-b px-5 py-2" style={{ borderColor: 'var(--bp-line-soft)' }}>
          <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--bp-muted)' }} />
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter list…"
            className="w-full bg-transparent text-[16px] sm:text-xs focus:outline-none"
            style={{ color: 'var(--bp-ink)' }}
          />
        </div>

        <div className="bp-scroll-touch flex-1 divide-y overflow-y-auto px-5 pb-3" style={{ borderColor: 'var(--bp-line-soft)' }}>
          {items.slice(0, 150).map((item) => (
            <button
              key={`${item.kind}-${item.id}`}
              type="button"
              onClick={() => {
                onSelect({ kind: item.kind, id: item.id });
                onClose();
              }}
              className="flex min-h-[48px] w-full items-center justify-between gap-3 py-3 text-left transition-colors hover:bg-[var(--bp-surface-hover)] active:bg-white/5"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[12px]" style={{ color: tabKindColor(item.kind) }}>
                    {item.id}
                  </span>
                  <span className="truncate text-[13px]" style={{ color: 'var(--bp-ink)' }}>
                    {item.name}
                  </span>
                </div>
              </div>
              <span className="shrink-0 font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
                {item.meta}
              </span>
            </button>
          ))}
          {items.length > 150 && (
            <div className="py-4 text-center font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
              Showing 150 of {items.length} entries — refine the filter above to narrow results.
            </div>
          )}
          {items.length === 0 && (
            <div className="py-10 text-center font-mono text-xs" style={{ color: 'var(--bp-muted)' }}>
              No entries in {domain} domain.
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
