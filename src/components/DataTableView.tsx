import { ArrowUpDown, Download } from 'lucide-react';
import { useMemo, useState } from 'react';
import { exportNodesToCsv, triggerDownload } from '../lib/graphUtils.ts';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { GraphEdge, GraphNode } from '../types/graph.ts';

interface DataTableViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  onInspectNode: (nodeId: string) => void;
  onOpenAnalytics?: () => void;
}

type SortKey = 'externalId' | 'label' | 'group' | 'domain' | 'cvss' | 'epss' | 'degree';

export function DataTableView({ nodes, edges, onInspectNode, onOpenAnalytics }: DataTableViewProps) {
  const [tab, setTab] = useState<'nodes' | 'edges'>('nodes');
  const [sortKey, setSortKey] = useState<SortKey>('cvss');
  const [sortAsc, setSortAsc] = useState(false);

  const degreeMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of edges) {
      map.set(e.source, (map.get(e.source) ?? 0) + 1);
      map.set(e.target, (map.get(e.target) ?? 0) + 1);
    }
    return map;
  }, [edges]);

  const sortedNodes = useMemo(() => {
    const copy = [...nodes];
    copy.sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'cvss') cmp = (a.cvss ?? -1) - (b.cvss ?? -1);
      else if (sortKey === 'epss') cmp = (a.epss ?? -1) - (b.epss ?? -1);
      else if (sortKey === 'degree') cmp = (degreeMap.get(a.id) ?? 0) - (degreeMap.get(b.id) ?? 0);
      else cmp = String(a[sortKey] ?? '').localeCompare(String(b[sortKey] ?? ''));
      return sortAsc ? cmp : -cmp;
    });
    return copy;
  }, [nodes, sortKey, sortAsc, degreeMap]);

  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortAsc(!sortAsc);
    else {
      setSortKey(key);
      setSortAsc(key === 'externalId' || key === 'label');
    }
  };

  return (
    <div className="flex h-full flex-col" style={{ backgroundColor: 'var(--bg-canvas)' }}>
      {/* Sub-toolbar */}
      <div
        className="flex flex-wrap items-center justify-between gap-4 border-b px-6 py-3"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div
          className="inline-flex border p-0.5"
          style={{ backgroundColor: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
        >
          <button
            type="button"
            onClick={() => setTab('nodes')}
            className="whitespace-nowrap shrink-0 px-3 py-1 text-xs font-medium transition-colors"
            style={{
              backgroundColor: tab === 'nodes' ? 'var(--bg-elevated)' : 'transparent',
              color: tab === 'nodes' ? 'var(--text-primary)' : 'var(--text-muted)',
            }}
          >
            Nodes ({nodes.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('edges')}
            className="whitespace-nowrap shrink-0 px-3 py-1 text-xs font-medium transition-colors"
            style={{
              backgroundColor: tab === 'edges' ? 'var(--bg-elevated)' : 'transparent',
              color: tab === 'edges' ? 'var(--text-primary)' : 'var(--text-muted)',
            }}
          >
            Edges ({edges.length})
          </button>
          {onOpenAnalytics && (
            <button
              type="button"
              onClick={onOpenAnalytics}
              className="whitespace-nowrap shrink-0 px-3 py-1 text-xs font-medium transition-colors"
              style={{ color: 'var(--text-muted)' }}
            >
              Analytics &amp; Matrix
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => triggerDownload('attack-graph-nodes.csv', exportNodesToCsv(sortedNodes), 'text/csv')}
            className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
            style={{
              backgroundColor: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={() =>
              triggerDownload(
                'attack-graph-filtered.json',
                JSON.stringify({ nodes: sortedNodes, edges }, null, 2),
                'application/json'
              )
            }
            className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
            style={{
              backgroundColor: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export Flat JSON</span>
          </button>
        </div>
      </div>

      {/* Table body */}
      <div className="flex-1 overflow-auto">
        {tab === 'nodes' ? (
          <table className="w-full min-w-[760px] border-collapse text-left text-xs">
            <thead
              className="sticky top-0 z-10 border-b"
              style={{
                backgroundColor: 'var(--bg-elevated)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <tr>
                {[
                  { key: 'externalId' as SortKey, label: 'ID', align: 'text-left' },
                  { key: 'label' as SortKey, label: 'Name / Title', align: 'text-left' },
                  { key: 'group' as SortKey, label: 'Group', align: 'text-left' },
                  { key: 'domain' as SortKey, label: 'Domain', align: 'text-left' },
                  { key: 'cvss' as SortKey, label: 'CVSS', align: 'text-right' },
                  { key: 'epss' as SortKey, label: 'EPSS', align: 'text-right' },
                  { key: 'degree' as SortKey, label: 'Links', align: 'text-right' },
                ].map((col) => (
                  <th key={col.key} className={`px-4 py-2.5 font-medium ${col.align}`}>
                    <button
                      type="button"
                      onClick={() => handleSort(col.key)}
                      className="inline-flex items-center gap-1 hover:underline"
                    >
                      <span>{col.label}</span>
                      <ArrowUpDown className="h-3 w-3 opacity-60" />
                    </button>
                  </th>
                ))}
                <th className="px-4 py-2.5 font-medium">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {sortedNodes.map((n) => (
                <tr
                  key={n.id}
                  onClick={() => onInspectNode(n.id)}
                  className="cursor-pointer transition-colors"
                  style={{ borderColor: 'var(--border-subtle)' }}
                  onMouseEnter={(e) => {
                    e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
                  }}
                  onMouseLeave={(e) => {
                    e.currentTarget.style.backgroundColor = 'transparent';
                  }}
                >
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono font-medium" style={{ color: NODE_GROUP_META[n.group].color }}>
                    {n.externalId}
                  </td>
                  <td className="max-w-md truncate px-4 py-2.5" style={{ color: 'var(--text-primary)' }}>
                    {n.label}
                    {n.kev ? ' · KEV' : ''}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5" style={{ color: 'var(--text-secondary)' }}>
                    {NODE_GROUP_META[n.group].shortLabel}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 capitalize" style={{ color: 'var(--text-muted)' }}>
                    {n.domain === 'ics' ? 'ICS' : n.domain}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono tabular-nums" style={{ color: typeof n.cvss === 'number' && n.cvss >= 9 ? 'var(--threat)' : 'var(--text-secondary)' }}>
                    {typeof n.cvss === 'number' ? n.cvss.toFixed(1) : '—'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono tabular-nums" style={{ color: typeof n.epss === 'number' && n.epss >= 0.7 ? 'var(--threat)' : 'var(--text-muted)' }}>
                    {typeof n.epss === 'number' ? `${(n.epss * 100).toFixed(1)}%` : '—'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono tabular-nums" style={{ color: 'var(--text-muted)' }}>
                    {degreeMap.get(n.id) ?? 0}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5" style={{ color: 'var(--text-muted)' }}>
                    {n.source}
                  </td>
                </tr>
              ))}
              {sortedNodes.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-sm" style={{ color: 'var(--text-muted)' }}>
                    No nodes match your current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        ) : (
          <table className="w-full min-w-[680px] border-collapse text-left text-xs">
            <thead
              className="sticky top-0 z-10 border-b"
              style={{
                backgroundColor: 'var(--bg-elevated)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <tr>
                <th className="px-4 py-2.5 font-medium">Source</th>
                <th className="px-4 py-2.5 font-medium">Relationship</th>
                <th className="px-4 py-2.5 font-medium">Target</th>
              </tr>
            </thead>
            <tbody className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {edges.map((e) => {
                const src = byId.get(e.source);
                const tgt = byId.get(e.target);
                return (
                  <tr key={e.id} style={{ borderColor: 'var(--border-subtle)' }}>
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => onInspectNode(e.source)}
                        className="text-left hover:underline"
                      >
                        <span className="font-mono font-medium" style={{ color: src ? NODE_GROUP_META[src.group].color : 'var(--text-primary)' }}>
                          {e.source}
                        </span>
                        {src && <span className="ml-2" style={{ color: 'var(--text-secondary)' }}>{src.label}</span>}
                      </button>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      {e.label}
                    </td>
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => onInspectNode(e.target)}
                        className="text-left hover:underline"
                      >
                        <span className="font-mono font-medium" style={{ color: tgt ? NODE_GROUP_META[tgt.group].color : 'var(--text-primary)' }}>
                          {e.target}
                        </span>
                        {tgt && <span className="ml-2" style={{ color: 'var(--text-secondary)' }}>{tgt.label}</span>}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
