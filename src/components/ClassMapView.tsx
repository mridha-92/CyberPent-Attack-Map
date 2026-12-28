import { useMemo } from 'react';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type {
  ClassMapGroupBy,
  ClassMapSortBy,
  GraphEdge,
  GraphNode,
} from '../types/graph.ts';

interface ClassMapViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  allNodes: GraphNode[];
  allEdges: GraphEdge[];
  groupBy: ClassMapGroupBy;
  sortBy: ClassMapSortBy;
  selectedNodeId: string | null;
  onChangeGroupBy: (next: ClassMapGroupBy) => void;
  onChangeSortBy: (next: ClassMapSortBy) => void;
  onSelectNode: (nodeId: string) => void;
  onOpenInGraph: (nodeId: string) => void;
}

interface ClassBucket {
  id: string;
  code: string;
  title: string;
  subtitle: string;
  domain: string;
  accentColor: string;
  cves: GraphNode[];
  techniqueIds: string[];
  defenseIds: string[];
  kevCount: number;
  peakEpss: number;
  peakCvss: number;
}

function sortCves(list: GraphNode[], sortBy: ClassMapSortBy): GraphNode[] {
  return [...list].sort((a, b) => {
    if (sortBy === 'epss') {
      return (b.epss ?? -1) - (a.epss ?? -1) || (b.cvss ?? 0) - (a.cvss ?? 0);
    }
    if (sortBy === 'cvss') {
      return (b.cvss ?? -1) - (a.cvss ?? -1) || (b.epss ?? 0) - (a.epss ?? 0);
    }
    return (b.dateAdded ?? '').localeCompare(a.dateAdded ?? '');
  });
}

export function ClassMapView({
  nodes,
  edges,
  allNodes,
  allEdges,
  groupBy,
  sortBy,
  selectedNodeId,
  onChangeGroupBy,
  onChangeSortBy,
  onSelectNode,
  onOpenInGraph,
}: ClassMapViewProps) {
  const buckets = useMemo<ClassBucket[]>(() => {
    const activeCves = nodes.filter((n) => n.group === 'cve');
    const byId = new Map(allNodes.map((n) => [n.id, n]));
    const fwd = new Map<string, GraphEdge[]>();
    for (const e of allEdges) {
      const list = fwd.get(e.source) ?? [];
      list.push(e);
      fwd.set(e.source, list);
    }

    const collectDownstream = (startIds: string[]) => {
      const techIds = new Set<string>();
      const defIds = new Set<string>();
      const visited = new Set<string>(startIds);
      const queue = startIds.map((id) => ({ id, depth: 0 }));
      while (queue.length > 0) {
        const { id, depth } = queue.shift()!;
        if (depth >= 4) continue;
        for (const e of fwd.get(id) ?? []) {
          if (visited.has(e.target)) continue;
          visited.add(e.target);
          const target = byId.get(e.target);
          if (!target) continue;
          if (target.group === 'technique' || target.group === 'subtechnique') techIds.add(target.id);
          if (target.group === 'mitigation' || target.group === 'd3fend') defIds.add(target.id);
          queue.push({ id: target.id, depth: depth + 1 });
        }
      }
      return { techIds: Array.from(techIds), defIds: Array.from(defIds) };
    };

    if (groupBy === 'domain') {
      const domOrder: Array<{ id: GraphNode['domain']; code: string; title: string; subtitle: string }> = [
        { id: 'enterprise', code: 'ENTERPRISE', title: 'Enterprise IT & Cloud', subtitle: 'Public gateways, identity, web applications, and endpoints' },
        { id: 'mobile', code: 'MOBILE', title: 'Mobile Endpoints (iOS / Android)', subtitle: 'Kernel drivers, zero-click messaging, and client parsers' },
        { id: 'ics', code: 'ICS / OT', title: 'Industrial Control Systems', subtitle: 'PLCs, HMIs, SCADA gateways, and field controller networks' },
      ];
      return domOrder
        .map((dom) => {
          const cves = sortCves(activeCves.filter((c) => c.domain === dom.id), sortBy);
          const { techIds, defIds } = collectDownstream(cves.map((c) => c.id));
          return {
            id: dom.id,
            code: dom.code,
            title: dom.title,
            subtitle: dom.subtitle,
            domain: dom.id,
            accentColor: 'var(--accent)',
            cves,
            techniqueIds: techIds,
            defenseIds: defIds,
            kevCount: cves.filter((c) => c.kev).length,
            peakEpss: Math.max(0, ...cves.map((c) => c.epss ?? 0)),
            peakCvss: Math.max(0, ...cves.map((c) => c.cvss ?? 0)),
          };
        })
        .filter((b) => b.cves.length > 0);
    }

    if (groupBy === 'tactic') {
      const tactics = allNodes.filter((n) => n.group === 'tactic');
      const rev = new Map<string, string[]>();
      for (const e of allEdges) {
        const list = rev.get(e.target) ?? [];
        list.push(e.source);
        rev.set(e.target, list);
      }
      const activeCveIds = new Set(activeCves.map((c) => c.id));
      return tactics
        .map((tac) => {
          const visited = new Set<string>([tac.id]);
          const queue = [{ id: tac.id, depth: 0 }];
          const matchedCves = new Map<string, GraphNode>();
          while (queue.length > 0) {
            const { id, depth } = queue.shift()!;
            if (depth >= 4) continue;
            for (const prev of rev.get(id) ?? []) {
              if (visited.has(prev)) continue;
              visited.add(prev);
              if (activeCveIds.has(prev)) {
                const cveNode = byId.get(prev);
                if (cveNode) matchedCves.set(prev, cveNode);
              }
              queue.push({ id: prev, depth: depth + 1 });
            }
          }
          const cves = sortCves(Array.from(matchedCves.values()), sortBy);
          const techIds = (rev.get(tac.id) ?? []).filter((id) => {
            const n = byId.get(id);
            return n?.group === 'technique' || n?.group === 'subtechnique';
          });
          const { defIds } = collectDownstream(techIds);
          return {
            id: tac.id,
            code: tac.externalId,
            title: tac.label,
            subtitle: tac.description,
            domain: tac.domain,
            accentColor: NODE_GROUP_META.tactic.color,
            cves,
            techniqueIds: techIds,
            defenseIds: defIds,
            kevCount: cves.filter((c) => c.kev).length,
            peakEpss: Math.max(0, ...cves.map((c) => c.epss ?? 0)),
            peakCvss: Math.max(0, ...cves.map((c) => c.cvss ?? 0)),
          };
        })
        .filter((b) => b.cves.length > 0)
        .sort((a, b) => b.cves.length - a.cves.length || b.peakEpss - a.peakEpss);
    }

    // Default: Group by CWE Weakness Class (HexBrain core layout)
    const activeCveSet = new Set(activeCves.map((c) => c.id));
    const cweMap = new Map<string, GraphNode[]>();
    const unmapped: GraphNode[] = [];

    for (const cve of activeCves) {
      const cweEdges = edges.filter(
        (e) => e.source === cve.id && e.relationship === 'exploits_weakness'
      );
      const fallbackEdges =
        cweEdges.length > 0
          ? cweEdges
          : allEdges.filter((e) => e.source === cve.id && e.relationship === 'exploits_weakness');

      if (fallbackEdges.length === 0) {
        unmapped.push(cve);
        continue;
      }
      for (const e of fallbackEdges) {
        const list = cweMap.get(e.target) ?? [];
        if (!list.some((x) => x.id === cve.id)) list.push(cve);
        cweMap.set(e.target, list);
      }
    }

    const result: ClassBucket[] = [];
    for (const [cweId, list] of cweMap.entries()) {
      const filteredList = sortCves(list.filter((c) => activeCveSet.has(c.id)), sortBy);
      if (filteredList.length === 0) continue;
      const cweNode = byId.get(cweId);
      const { techIds, defIds } = collectDownstream([cweId]);
      result.push({
        id: cweId,
        code: cweId,
        title: cweNode?.label ?? cweId,
        subtitle: cweNode?.bypassContext ?? cweNode?.description ?? '',
        domain: 'cross',
        accentColor: NODE_GROUP_META.cwe.color,
        cves: filteredList,
        techniqueIds: techIds,
        defenseIds: defIds,
        kevCount: filteredList.filter((c) => c.kev).length,
        peakEpss: Math.max(0, ...filteredList.map((c) => c.epss ?? 0)),
        peakCvss: Math.max(0, ...filteredList.map((c) => c.cvss ?? 0)),
      });
    }

    if (unmapped.length > 0) {
      const sorted = sortCves(unmapped, sortBy);
      const { techIds, defIds } = collectDownstream(sorted.map((c) => c.id));
      result.push({
        id: 'UNMAPPED',
        code: 'OTHER',
        title: 'Direct ATT&CK Mapped',
        subtitle: 'Vulnerabilities mapped directly to ATT&CK techniques without a CWE bridge.',
        domain: 'cross',
        accentColor: 'var(--text-muted)',
        cves: sorted,
        techniqueIds: techIds,
        defenseIds: defIds,
        kevCount: sorted.filter((c) => c.kev).length,
        peakEpss: Math.max(0, ...sorted.map((c) => c.epss ?? 0)),
        peakCvss: Math.max(0, ...sorted.map((c) => c.cvss ?? 0)),
      });
    }

    return result.sort((a, b) => b.cves.length - a.cves.length || b.kevCount - a.kevCount || b.peakEpss - a.peakEpss);
  }, [nodes, edges, allNodes, allEdges, groupBy, sortBy]);

  const totalActiveCves = nodes.filter((n) => n.group === 'cve').length;
  const totalKev = nodes.filter((n) => n.group === 'cve' && n.kev).length;
  const highEpss = nodes.filter((n) => n.group === 'cve' && (n.epss ?? 0) >= 0.7).length;

  return (
    <div className="flex h-full flex-col overflow-hidden" style={{ backgroundColor: 'var(--bg-canvas)' }}>
      {/* Compact HexBrain-style strip header */}
      <div
        className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b px-4 py-2"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="font-mono font-semibold tabular-nums" style={{ color: 'var(--text-primary)' }}>
            {buckets.length} classes
          </span>
          <span aria-hidden="true" style={{ color: 'var(--border-strong)' }}>·</span>
          <span className="font-mono tabular-nums" style={{ color: 'var(--text-secondary)' }}>
            {totalActiveCves} CVEs
          </span>
          <span aria-hidden="true" style={{ color: 'var(--border-strong)' }}>·</span>
          <span className="font-mono tabular-nums" style={{ color: 'var(--threat)' }}>
            {totalKev} KEV active
          </span>
          <span aria-hidden="true" style={{ color: 'var(--border-strong)' }}>·</span>
          <span className="font-mono tabular-nums" style={{ color: 'var(--text-muted)' }}>
            {highEpss} EPSS ≥ 70%
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            className="inline-flex rounded border p-0.5"
            style={{ backgroundColor: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            role="group"
            aria-label="Group vulnerabilities by"
          >
            {(
              [
                { id: 'cwe', label: 'By CWE' },
                { id: 'tactic', label: 'By Tactic' },
                { id: 'domain', label: 'By Domain' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => onChangeGroupBy(opt.id)}
                className="whitespace-nowrap shrink-0 rounded-sm px-2 py-0.5 text-[11px] font-medium transition-colors"
                style={{
                  backgroundColor: groupBy === opt.id ? 'var(--bg-hover)' : 'transparent',
                  color: groupBy === opt.id ? 'var(--text-primary)' : 'var(--text-muted)',
                }}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Sort class items by"
            value={sortBy}
            onChange={(e) => onChangeSortBy(e.target.value as ClassMapSortBy)}
            className="h-6 rounded border px-2 text-[11px] focus:outline-none"
            style={{
              backgroundColor: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
          >
            <option value="epss">Sort: EPSS</option>
            <option value="cvss">Sort: CVSS</option>
            <option value="date">Sort: Newest</option>
          </select>
        </div>
      </div>

      {/* Dense Grouped Class Map Grid */}
      <div className="flex-1 overflow-y-auto p-3">
        {buckets.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center text-center">
            <p className="text-sm font-medium" style={{ color: 'var(--text-primary)' }}>
              No vulnerability classes match your filters
            </p>
            <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
              Adjust search text, CVSS/EPSS sliders, or domain toggles in the left rail.
            </p>
          </div>
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {buckets.map((bucket) => {
              const isHeaderSelected = selectedNodeId === bucket.id;
              return (
                <section
                  key={bucket.id}
                  className="flex flex-col border transition-colors"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: isHeaderSelected ? 'var(--accent)' : 'var(--border-subtle)',
                  }}
                >
                  {/* Group Header */}
                  <div
                    className="flex items-start justify-between gap-2 border-b px-3 py-2.5"
                    style={{
                      backgroundColor: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        if (bucket.id !== 'UNMAPPED' && groupBy !== 'domain') {
                          onSelectNode(bucket.id);
                        }
                      }}
                      className="min-w-0 text-left focus:outline-none"
                    >
                      <div className="flex items-center gap-1.5 font-mono text-[10.5px]">
                        <span style={{ color: bucket.accentColor }}>{bucket.code}</span>
                        <span aria-hidden="true" style={{ color: 'var(--text-muted)' }}>·</span>
                        <span className="tabular-nums" style={{ color: 'var(--text-muted)' }}>
                          {bucket.cves.length} CVE{bucket.cves.length === 1 ? '' : 's'}
                        </span>
                        {bucket.kevCount > 0 && (
                          <>
                            <span aria-hidden="true" style={{ color: 'var(--text-muted)' }}>·</span>
                            <span className="tabular-nums font-medium" style={{ color: 'var(--threat)' }}>
                              {bucket.kevCount} KEV
                            </span>
                          </>
                        )}
                      </div>
                      <h3 className="mt-0.5 truncate text-xs font-semibold" style={{ color: 'var(--text-primary)' }}>
                        {bucket.title}
                      </h3>
                    </button>

                    {bucket.id !== 'UNMAPPED' && groupBy !== 'domain' && (
                      <button
                        type="button"
                        onClick={() => onOpenInGraph(bucket.id)}
                        className="shrink-0 whitespace-nowrap rounded px-1.5 py-0.5 text-[10.5px] font-medium transition-opacity hover:opacity-80"
                        style={{ color: 'var(--accent)' }}
                      >
                        Graph
                      </button>
                    )}
                  </div>

                  {/* Subtle EPSS Peak Bar */}
                  <div
                    className="flex items-center justify-between gap-3 border-b px-3 py-1.5 text-[10.5px]"
                    style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
                  >
                    <span className="truncate">
                      {bucket.techniqueIds.length} techniques · {bucket.defenseIds.length} defenses
                    </span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className="font-mono tabular-nums">
                        Max EPSS {(bucket.peakEpss * 100).toFixed(1)}%
                      </span>
                      <span
                        className="inline-block h-1.5 w-12 overflow-hidden rounded-xs"
                        style={{ backgroundColor: 'var(--border-subtle)' }}
                        aria-hidden="true"
                      >
                        <span
                          className="block h-full"
                          style={{
                            width: `${Math.min(100, Math.round(bucket.peakEpss * 100))}%`,
                            backgroundColor: bucket.peakEpss >= 0.7 ? 'var(--threat)' : 'var(--accent)',
                          }}
                        />
                      </span>
                    </div>
                  </div>

                  {/* Compact Vulnerability Rows */}
                  <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                    {bucket.cves.map((cve) => {
                      const active = selectedNodeId === cve.id;
                      const epssPct = typeof cve.epss === 'number' ? cve.epss * 100 : null;
                      return (
                        <button
                          key={`${bucket.id}-${cve.id}`}
                          type="button"
                          onClick={() => onSelectNode(cve.id)}
                          className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors focus:outline-none"
                          style={{
                            borderColor: 'var(--border-subtle)',
                            backgroundColor: active ? 'var(--accent-subtle)' : 'transparent',
                          }}
                          onMouseEnter={(e) => {
                            if (!active) e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
                          }}
                          onMouseLeave={(e) => {
                            if (!active) e.currentTarget.style.backgroundColor = 'transparent';
                          }}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span
                                className="shrink-0 font-mono text-[11px] font-medium tabular-nums"
                                style={{ color: cve.kev ? 'var(--threat)' : 'var(--text-primary)' }}
                              >
                                {cve.externalId}
                              </span>
                              {cve.kev && (
                                <span
                                  className="shrink-0 font-mono text-[9.5px] font-semibold"
                                  style={{ color: 'var(--threat)' }}
                                >
                                  KEV
                                </span>
                              )}
                              {cve.ransomware && (
                                <span
                                  className="shrink-0 font-mono text-[9.5px]"
                                  style={{ color: 'var(--warn)' }}
                                >
                                  RANSOM
                                </span>
                              )}
                            </div>
                            <div className="mt-0.5 truncate text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                              {cve.label}
                            </div>
                          </div>

                          <div className="shrink-0 text-right font-mono text-[10.5px] tabular-nums">
                            <div
                              style={{
                                color:
                                  typeof cve.cvss === 'number' && cve.cvss >= 9
                                    ? 'var(--threat)'
                                    : 'var(--text-primary)',
                              }}
                            >
                              {typeof cve.cvss === 'number' ? cve.cvss.toFixed(1) : '—'}
                            </div>
                            <div style={{ color: epssPct !== null && epssPct >= 70 ? 'var(--threat)' : 'var(--text-muted)' }}>
                              {epssPct !== null ? `${epssPct.toFixed(1)}%` : '—'}
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </section>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
