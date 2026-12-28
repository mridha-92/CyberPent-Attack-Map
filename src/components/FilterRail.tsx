import { RotateCcw, Search, X } from 'lucide-react';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { AttackDomain, FilterState, GraphNode, NodeGroup } from '../types/graph.ts';

interface FilterRailProps {
  filters: FilterState;
  allNodes: GraphNode[];
  filteredCount: number;
  onChange: (next: FilterState) => void;
  onReset: () => void;
  onCloseMobile?: () => void;
}

const DOMAIN_OPTIONS: Array<{ id: AttackDomain; label: string }> = [
  { id: 'enterprise', label: 'Enterprise' },
  { id: 'mobile', label: 'Mobile' },
  { id: 'ics', label: 'ICS / OT' },
  { id: 'cross', label: 'Cross-Domain' },
];

const GROUP_ORDER: NodeGroup[] = [
  'cve',
  'cwe',
  'capec',
  'technique',
  'subtechnique',
  'tactic',
  'mitigation',
  'd3fend',
  'group',
  'software',
];

function ShapeGlyph({ group, color }: { group: NodeGroup; color: string }) {
  return (
    <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true" className="shrink-0">
      {group === 'cve' && <polygon points="7,1 13,7 7,13 1,7" fill={color} />}
      {group === 'cwe' && <rect x="2" y="2" width="10" height="10" rx="2" fill={color} />}
      {group === 'capec' && <polygon points="7,1.5 13,12 1,12" fill={color} />}
      {(group === 'technique' || group === 'subtechnique') && <circle cx="7" cy="7" r={group === 'technique' ? '5.2' : '4'} fill={color} />}
      {group === 'tactic' && <polygon points="4,1.5 10,1.5 13,7 10,12.5 4,12.5 1,7" fill={color} />}
      {group === 'mitigation' && <polygon points="7,1.2 12.5,5 10.5,12 3.5,12 1.5,5" fill={color} />}
      {group === 'd3fend' && <polygon points="2,2.5 10,2.5 13,7 10,11.5 2,11.5" fill={color} />}
      {group === 'group' && <polygon points="4.5,1.2 9.5,1.2 12.8,4.5 12.8,9.5 9.5,12.8 4.5,12.8 1.2,9.5 1.2,4.5" fill={color} />}
      {group === 'software' && <polygon points="1.5,2.5 12.5,2.5 7,12" fill={color} />}
    </svg>
  );
}

export function FilterRail({
  filters,
  allNodes,
  filteredCount,
  onChange,
  onReset,
  onCloseMobile,
}: FilterRailProps) {
  const countsByGroup = allNodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.group] = (acc[n.group] ?? 0) + 1;
    return acc;
  }, {});

  const countsByDomain = allNodes.reduce<Record<string, number>>((acc, n) => {
    acc[n.domain] = (acc[n.domain] ?? 0) + 1;
    return acc;
  }, {});

  const hasActiveScope = Boolean(
    filters.search ||
      filters.kevOnly ||
      filters.ransomwareOnly ||
      filters.minCvss > 0 ||
      filters.minEpss > 0 ||
      filters.tacticFilter ||
      filters.mitigationFocus ||
      Object.values(filters.domains).some((v) => !v) ||
      Object.values(filters.groups).some((v) => !v)
  );

  return (
    <aside
      className="flex h-full w-64 shrink-0 flex-col border-r"
      style={{
        backgroundColor: 'var(--bg-surface)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div
        className="flex items-center justify-between border-b px-4 py-3"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div>
          <h2 className="text-xs font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
            Filters
          </h2>
          <p className="mt-0.5 font-mono text-[11px] tabular-nums" style={{ color: 'var(--text-muted)' }}>
            {filteredCount} / {allNodes.length} nodes
          </p>
        </div>
        <div className="flex items-center gap-1">
          {hasActiveScope && (
            <button
              type="button"
              onClick={onReset}
              title="Reset all filters"
              className="inline-flex h-7 items-center gap-1 rounded px-2 text-[11px] font-medium transition-colors hover:opacity-80"
              style={{ color: 'var(--accent)' }}
            >
              <RotateCcw className="h-3 w-3" />
              Reset
            </button>
          )}
          {onCloseMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              aria-label="Close filters"
              className="inline-flex h-7 w-7 items-center justify-center rounded lg:hidden"
              style={{ color: 'var(--text-muted)' }}
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto px-4 py-4">
        {/* Search */}
        <div>
          <label
            htmlFor="graph-search"
            className="mb-1.5 block text-xs font-medium"
            style={{ color: 'var(--text-secondary)' }}
          >
            Search entities
          </label>
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
              style={{ color: 'var(--text-muted)' }}
            />
            <input
              id="graph-search"
              type="text"
              value={filters.search}
              onChange={(e) => onChange({ ...filters, search: e.target.value })}
              placeholder="CVE, T1190, vendor..."
              className="w-full rounded-md border py-1.5 pl-8 pr-7 text-xs focus:outline-none focus-visible:ring-1"
              style={{
                backgroundColor: 'var(--bg-canvas)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-primary)',
              }}
            />
            {filters.search && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => onChange({ ...filters, search: '' })}
                className="absolute right-2 top-1/2 -translate-y-1/2"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        {/* Active Tactic or Mitigation scope */}
        {(filters.tacticFilter || filters.mitigationFocus) && (
          <div
            className="space-y-1.5 border-y py-3"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <div className="text-[11px] font-medium" style={{ color: 'var(--text-muted)' }}>
              Active focus scope
            </div>
            {filters.tacticFilter && (
              <div className="flex items-center justify-between text-xs">
                <span className="truncate font-mono" style={{ color: 'var(--text-primary)' }}>
                  Tactic: {filters.tacticFilter}
                </span>
                <button
                  type="button"
                  onClick={() => onChange({ ...filters, tacticFilter: null })}
                  className="text-[11px] hover:underline"
                  style={{ color: 'var(--accent)' }}
                >
                  Clear
                </button>
              </div>
            )}
            {filters.mitigationFocus && (
              <div className="flex items-center justify-between text-xs">
                <span className="truncate font-mono" style={{ color: 'var(--text-primary)' }}>
                  Defense: {filters.mitigationFocus}
                </span>
                <button
                  type="button"
                  onClick={() => onChange({ ...filters, mitigationFocus: null })}
                  className="text-[11px] hover:underline"
                  style={{ color: 'var(--accent)' }}
                >
                  Clear
                </button>
              </div>
            )}
          </div>
        )}

        {/* Domains */}
        <fieldset>
          <legend className="mb-2 text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
            ATT&amp;CK domains
          </legend>
          <div className="space-y-1">
            {DOMAIN_OPTIONS.map((dom) => {
              const checked = filters.domains[dom.id];
              return (
                <label
                  key={dom.id}
                  className="flex cursor-pointer items-center justify-between rounded px-1.5 py-1 text-xs transition-colors"
                  style={{ color: checked ? 'var(--text-primary)' : 'var(--text-muted)' }}
                >
                  <span className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        onChange({
                          ...filters,
                          domains: { ...filters.domains, [dom.id]: !checked },
                        })
                      }
                      className="h-3.5 w-3.5 accent-blue-600"
                    />
                    <span>{dom.label}</span>
                  </span>
                  <span className="font-mono text-[11px] tabular-nums" style={{ color: 'var(--text-muted)' }}>
                    {countsByDomain[dom.id] ?? 0}
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>

        {/* Vulnerability severity & exploitation */}
        <div
          className="space-y-3 border-t pt-4"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center justify-between">
            <label htmlFor="cvss-slider" className="text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
              Minimum CVSS
            </label>
            <span className="font-mono text-xs tabular-nums" style={{ color: 'var(--text-primary)' }}>
              {filters.minCvss.toFixed(1)}
            </span>
          </div>
          <input
            id="cvss-slider"
            type="range"
            min={0}
            max={10}
            step={0.5}
            value={filters.minCvss}
            onChange={(e) => onChange({ ...filters, minCvss: Number(e.target.value) })}
            className="w-full accent-blue-600"
          />

          <div className="flex items-center justify-between pt-1">
            <label htmlFor="epss-slider" className="text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
              Minimum EPSS
            </label>
            <span className="font-mono text-xs tabular-nums" style={{ color: filters.minEpss >= 70 ? 'var(--threat)' : 'var(--text-primary)' }}>
              {filters.minEpss}%
            </span>
          </div>
          <input
            id="epss-slider"
            type="range"
            min={0}
            max={95}
            step={5}
            value={filters.minEpss}
            onChange={(e) => onChange({ ...filters, minEpss: Number(e.target.value) })}
            className="w-full accent-red-500"
          />

          <div className="space-y-1">
            <label
              className="flex cursor-pointer items-center gap-2 rounded px-1 py-1 text-xs"
              style={{ color: 'var(--text-primary)' }}
            >
              <input
                type="checkbox"
                checked={filters.kevOnly}
                onChange={() => onChange({ ...filters, kevOnly: !filters.kevOnly })}
                className="h-3.5 w-3.5 accent-blue-600"
              />
              <span>CISA KEV exploited only</span>
            </label>
            <label
              className="flex cursor-pointer items-center gap-2 rounded px-1 py-1 text-xs"
              style={{ color: 'var(--text-primary)' }}
            >
              <input
                type="checkbox"
                checked={filters.ransomwareOnly}
                onChange={() => onChange({ ...filters, ransomwareOnly: !filters.ransomwareOnly })}
                className="h-3.5 w-3.5 accent-blue-600"
              />
              <span>Ransomware-linked only</span>
            </label>
          </div>
        </div>

        {/* Entity groups / Legend */}
        <fieldset
          className="border-t pt-4"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="mb-2 flex items-center justify-between">
            <legend className="text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
              Entity types &amp; legend
            </legend>
            <button
              type="button"
              onClick={() => {
                const allOn = Object.values(filters.groups).every(Boolean);
                const nextGroups = { ...filters.groups };
                for (const key of GROUP_ORDER) nextGroups[key] = !allOn;
                if (allOn) {
                  nextGroups.cve = true;
                  nextGroups.technique = true;
                  nextGroups.mitigation = true;
                }
                onChange({ ...filters, groups: nextGroups });
              }}
              className="text-[11px] hover:underline"
              style={{ color: 'var(--accent)' }}
            >
              {Object.values(filters.groups).every(Boolean) ? 'Core only' : 'Show all'}
            </button>
          </div>
          <div className="space-y-0.5">
            {GROUP_ORDER.map((group) => {
              const meta = NODE_GROUP_META[group];
              const checked = filters.groups[group];
              return (
                <label
                  key={group}
                  className="flex cursor-pointer items-center justify-between rounded px-1.5 py-1 text-xs transition-colors"
                  style={{
                    color: checked ? 'var(--text-primary)' : 'var(--text-muted)',
                  }}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        onChange({
                          ...filters,
                          groups: { ...filters.groups, [group]: !checked },
                        })
                      }
                      className="h-3.5 w-3.5 shrink-0 accent-blue-600"
                    />
                    <ShapeGlyph group={group} color={checked ? meta.color : 'var(--border-strong)'} />
                    <span className="truncate">{meta.shortLabel}</span>
                  </span>
                  <span className="font-mono text-[11px] tabular-nums" style={{ color: 'var(--text-muted)' }}>
                    {countsByGroup[group] ?? 0}
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>
      </div>
    </aside>
  );
}
