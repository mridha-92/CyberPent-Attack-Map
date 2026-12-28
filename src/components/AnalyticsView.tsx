import * as d3 from 'd3';
import { useEffect, useMemo, useRef } from 'react';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { GraphEdge, GraphNode, ThemeMode } from '../types/graph.ts';

interface AnalyticsViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  theme: ThemeMode;
  onSelectTactic: (tacticId: string) => void;
  onSelectDefense: (defenseId: string) => void;
  onInspectNode: (nodeId: string) => void;
  onOpenTable?: () => void;
}

interface BarDatum {
  id: string;
  label: string;
  value: number;
  sublabel?: string;
  color: string;
}

function useD3HorizontalBars(
  ref: React.RefObject<SVGSVGElement | null>,
  data: BarDatum[],
  theme: ThemeMode,
  onBarClick?: (id: string) => void
) {
  useEffect(() => {
    const svgEl = ref.current;
    if (!svgEl) return;
    const width = Math.max(svgEl.clientWidth || 480, 320);
    const barHeight = 22;
    const gap = 10;
    const margin = { top: 8, right: 44, bottom: 16, left: 175 };
    const height = Math.max(120, margin.top + margin.bottom + data.length * (barHeight + gap));

    const labelColor = theme === 'light' ? '#334155' : theme === 'blueprint' ? '#b7cde8' : '#a1a1aa';
    const numColor = theme === 'light' ? '#0f172a' : theme === 'blueprint' ? '#ecf4ff' : '#ffffff';
    const trackColor = theme === 'light' ? '#edf1f5' : theme === 'blueprint' ? '#142c4c' : '#0d0d10';

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('height', height);

    const maxVal = d3.max(data, (d) => d.value) ?? 1;
    const x = d3.scaleLinear().domain([0, Math.max(1, maxVal)]).range([0, width - margin.left - margin.right]);
    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const rows = g
      .selectAll('g.bar-row')
      .data(data)
      .join('g')
      .attr('class', 'bar-row')
      .attr('transform', (_d, i) => `translate(0,${i * (barHeight + gap)})`)
      .style('cursor', onBarClick ? 'pointer' : 'default')
      .on('click', (_event, d) => onBarClick?.(d.id));

    rows
      .append('rect')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', width - margin.left - margin.right)
      .attr('height', barHeight)
      .attr('rx', 3)
      .attr('fill', trackColor);

    rows
      .append('rect')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', (d) => Math.max(2, x(d.value)))
      .attr('height', barHeight)
      .attr('rx', 3)
      .attr('fill', (d) => d.color)
      .attr('opacity', 0.88);

    rows
      .append('text')
      .attr('x', -10)
      .attr('y', barHeight / 2)
      .attr('dy', '0.35em')
      .attr('text-anchor', 'end')
      .attr('font-family', 'Public Sans, sans-serif')
      .attr('font-size', 11.5)
      .attr('fill', labelColor)
      .text((d) => (d.label.length > 26 ? `${d.label.slice(0, 24)}…` : d.label));

    rows
      .append('text')
      .attr('x', (d) => Math.max(2, x(d.value)) + 8)
      .attr('y', barHeight / 2)
      .attr('dy', '0.35em')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', 11)
      .attr('fill', numColor)
      .text((d) => String(d.value));
  }, [ref, data, theme, onBarClick]);
}

function useD3SeverityChart(
  ref: React.RefObject<SVGSVGElement | null>,
  buckets: Array<{ label: string; total: number; kev: number; color: string }>,
  theme: ThemeMode
) {
  useEffect(() => {
    const svgEl = ref.current;
    if (!svgEl) return;
    const width = Math.max(svgEl.clientWidth || 380, 280);
    const height = 210;
    const margin = { top: 18, right: 16, bottom: 32, left: 34 };

    const axisColor = theme === 'light' ? '#5c6675' : theme === 'blueprint' ? '#82a3cc' : '#71717a';
    const gridColor = theme === 'light' ? '#e5e9f0' : theme === 'blueprint' ? '#1a375e' : '#1e1e24';
    const numColor = theme === 'light' ? '#0f172a' : theme === 'blueprint' ? '#ecf4ff' : '#ffffff';

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('height', height);

    const innerW = width - margin.left - margin.right;
    const innerH = height - margin.top - margin.bottom;
    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const x = d3
      .scaleBand()
      .domain(buckets.map((b) => b.label))
      .range([0, innerW])
      .padding(0.32);

    const yMax = Math.max(1, d3.max(buckets, (b) => b.total) ?? 1);
    const y = d3.scaleLinear().domain([0, yMax]).nice(4).range([innerH, 0]);

    // Horizontal grid lines
    g.selectAll('line.grid')
      .data(y.ticks(4))
      .join('line')
      .attr('x1', 0)
      .attr('x2', innerW)
      .attr('y1', (d) => y(d))
      .attr('y2', (d) => y(d))
      .attr('stroke', gridColor)
      .attr('stroke-width', 1);

    g.selectAll('text.y-tick')
      .data(y.ticks(4))
      .join('text')
      .attr('x', -8)
      .attr('y', (d) => y(d))
      .attr('dy', '0.35em')
      .attr('text-anchor', 'end')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', 10)
      .attr('fill', axisColor)
      .text((d) => String(d));

    const barGroups = g.selectAll('g.sev').data(buckets).join('g');

    // Total bar
    barGroups
      .append('rect')
      .attr('x', (d) => x(d.label) ?? 0)
      .attr('y', (d) => y(d.total))
      .attr('width', x.bandwidth())
      .attr('height', (d) => innerH - y(d.total))
      .attr('rx', 2)
      .attr('fill', (d) => d.color)
      .attr('opacity', 0.35);

    // KEV overlay bar
    barGroups
      .append('rect')
      .attr('x', (d) => x(d.label) ?? 0)
      .attr('y', (d) => y(d.kev))
      .attr('width', x.bandwidth())
      .attr('height', (d) => innerH - y(d.kev))
      .attr('rx', 2)
      .attr('fill', (d) => d.color);

    barGroups
      .append('text')
      .attr('x', (d) => (x(d.label) ?? 0) + x.bandwidth() / 2)
      .attr('y', (d) => y(d.total) - 5)
      .attr('text-anchor', 'middle')
      .attr('font-family', 'IBM Plex Mono, monospace')
      .attr('font-size', 10.5)
      .attr('fill', numColor)
      .text((d) => String(d.total));

    barGroups
      .append('text')
      .attr('x', (d) => (x(d.label) ?? 0) + x.bandwidth() / 2)
      .attr('y', innerH + 18)
      .attr('text-anchor', 'middle')
      .attr('font-family', 'Public Sans, sans-serif')
      .attr('font-size', 11)
      .attr('fill', axisColor)
      .text((d) => d.label);
  }, [ref, buckets, theme]);
}

export function AnalyticsView({
  nodes,
  edges,
  theme,
  onSelectTactic,
  onSelectDefense,
  onInspectNode,
  onOpenTable,
}: AnalyticsViewProps) {
  const tacticSvgRef = useRef<SVGSVGElement | null>(null);
  const defenseSvgRef = useRef<SVGSVGElement | null>(null);
  const severitySvgRef = useRef<SVGSVGElement | null>(null);

  const metrics = useMemo(() => {
    const cves = nodes.filter((n) => n.group === 'cve');
    const kevCount = cves.filter((n) => n.kev).length;
    const highEpssCount = cves.filter((n) => (n.epss ?? 0) >= 0.7).length;
    const techs = nodes.filter((n) => n.group === 'technique' || n.group === 'subtechnique');
    const defenses = nodes.filter((n) => n.group === 'mitigation' || n.group === 'd3fend');
    return {
      totalCves: cves.length,
      kevCount,
      highEpssCount,
      techCount: techs.length,
      defenseCount: defenses.length,
      edgeCount: edges.length,
    };
  }, [nodes, edges]);

  // Compute tactic exposure by counting reachable CVEs per tactic
  const tacticBars = useMemo<BarDatum[]>(() => {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const rev = new Map<string, string[]>();
    for (const e of edges) {
      const arr = rev.get(e.target) ?? [];
      arr.push(e.source);
      rev.set(e.target, arr);
    }

    const tactics = nodes.filter((n) => n.group === 'tactic');
    const accent = theme === 'blueprint' ? '#d97706' : '#2563EB';
    return tactics
      .map((tac) => {
        const visited = new Set<string>([tac.id]);
        const queue = [{ id: tac.id, depth: 0 }];
        const cveHits = new Set<string>();
        while (queue.length > 0) {
          const { id, depth } = queue.shift()!;
          if (depth >= 4) continue;
          for (const prev of rev.get(id) ?? []) {
            if (!visited.has(prev)) {
              visited.add(prev);
              const node = byId.get(prev);
              if (node?.group === 'cve') cveHits.add(prev);
              queue.push({ id: prev, depth: depth + 1 });
            }
          }
        }
        return {
          id: tac.id,
          label: tac.label,
          value: cveHits.size,
          color: accent,
        };
      })
      .sort((a, b) => b.value - a.value)
      .slice(0, 10);
  }, [nodes, edges, theme]);

  // Compute mitigation & D3FEND leverage (number of reachable CVEs disrupted)
  const defenseBars = useMemo<BarDatum[]>(() => {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const rev = new Map<string, string[]>();
    for (const e of edges) {
      const arr = rev.get(e.target) ?? [];
      arr.push(e.source);
      rev.set(e.target, arr);
    }

    const defenses = nodes.filter((n) => n.group === 'mitigation' || n.group === 'd3fend');
    return defenses
      .map((def) => {
        const visited = new Set<string>([def.id]);
        const queue = [{ id: def.id, depth: 0 }];
        const cveHits = new Set<string>();
        while (queue.length > 0) {
          const { id, depth } = queue.shift()!;
          if (depth >= 4) continue;
          for (const prev of rev.get(id) ?? []) {
            if (!visited.has(prev)) {
              visited.add(prev);
              const node = byId.get(prev);
              if (node?.group === 'cve') cveHits.add(prev);
              queue.push({ id: prev, depth: depth + 1 });
            }
          }
        }
        return {
          id: def.id,
          label: `${def.externalId} ${def.label}`,
          value: cveHits.size,
          color: def.group === 'd3fend' ? NODE_GROUP_META.d3fend.color : NODE_GROUP_META.mitigation.color,
        };
      })
      .sort((a, b) => b.value - a.value)
      .slice(0, 10);
  }, [nodes, edges]);

  const severityBuckets = useMemo(() => {
    const cves = nodes.filter((n) => n.group === 'cve');
    const bands = [
      { key: 'critical', label: 'Critical', color: '#DC2626' },
      { key: 'high', label: 'High', color: '#EA580C' },
      { key: 'medium', label: 'Medium', color: '#D97706' },
      { key: 'low', label: 'Low', color: '#2563EB' },
    ];
    return bands.map((b) => {
      const matched = cves.filter((c) => (c.severity ?? 'unknown') === b.key);
      return {
        label: b.label,
        total: matched.length,
        kev: matched.filter((c) => c.kev).length,
        color: b.color,
      };
    });
  }, [nodes]);

  // Compact ATT&CK matrix columns
  const matrixColumns = useMemo(() => {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const tactics = nodes.filter((n) => n.group === 'tactic');
    const rev = new Map<string, string[]>();
    for (const e of edges) {
      const arr = rev.get(e.target) ?? [];
      arr.push(e.source);
      rev.set(e.target, arr);
    }

    const cveCountForTech = (techId: string): number => {
      const visited = new Set<string>([techId]);
      const queue = [{ id: techId, depth: 0 }];
      const hits = new Set<string>();
      while (queue.length > 0) {
        const { id, depth } = queue.shift()!;
        if (depth >= 3) continue;
        for (const prev of rev.get(id) ?? []) {
          if (!visited.has(prev)) {
            visited.add(prev);
            if (byId.get(prev)?.group === 'cve') hits.add(prev);
            queue.push({ id: prev, depth: depth + 1 });
          }
        }
      }
      return hits.size;
    };

    return tactics
      .map((tac) => {
        const techs = edges
          .filter((e) => e.relationship === 'belongs_to_tactic' && e.target === tac.id)
          .map((e) => byId.get(e.source))
          .filter((n): n is GraphNode => Boolean(n) && (n!.group === 'technique' || n!.group === 'subtechnique'))
          .map((t) => ({ node: t, cveCount: cveCountForTech(t.id) }))
          .sort((a, b) => b.cveCount - a.cveCount);
        return { tactic: tac, techs };
      })
      .filter((col) => col.techs.length > 0);
  }, [nodes, edges]);

  useD3HorizontalBars(tacticSvgRef, tacticBars, theme, onSelectTactic);
  useD3HorizontalBars(defenseSvgRef, defenseBars, theme, onSelectDefense);
  useD3SeverityChart(severitySvgRef, severityBuckets, theme);

  return (
    <div
      className="h-full overflow-y-auto px-6 py-6"
      style={{ backgroundColor: 'var(--bg-canvas)' }}
    >
      <div className="mx-auto max-w-[1400px] space-y-8">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1
              className="text-xl font-semibold tracking-tight"
              style={{ fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}
            >
              Exposure &amp; Mitigation Coverage
            </h1>
            <p className="mt-1 text-sm" style={{ color: 'var(--text-muted)' }}>
              Quantitative summaries computed dynamically from the active filtered graph using D3 scales. Click any bar or matrix cell to pivot directly back to the network graph.
            </p>
          </div>
          {onOpenTable && (
            <div
              className="inline-flex border p-0.5"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            >
              <button
                type="button"
                onClick={onOpenTable}
                className="whitespace-nowrap shrink-0 px-3 py-1 text-xs font-medium transition-colors"
                style={{ color: 'var(--text-muted)' }}
              >
                Data Table
              </button>
              <span
                className="whitespace-nowrap shrink-0 px-3 py-1 text-xs font-medium"
                style={{ backgroundColor: 'var(--bg-elevated)', color: 'var(--text-primary)' }}
              >
                Analytics &amp; Matrix
              </span>
            </div>
          )}
        </div>

        {/* Summary strip — single flat row with hairline dividers */}
        <div
          className="grid grid-cols-2 divide-x border-y sm:grid-cols-3 lg:grid-cols-6"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
          }}
        >
          {[
            { label: 'Vulnerabilities', value: metrics.totalCves, accent: false },
            { label: 'CISA KEV active', value: metrics.kevCount, accent: true },
            { label: 'EPSS ≥ 70% likely', value: metrics.highEpssCount, accent: true },
            { label: 'Mapped techniques', value: metrics.techCount, accent: false },
            { label: 'Mitigations & D3FEND', value: metrics.defenseCount, accent: false },
            { label: 'Graph relationships', value: metrics.edgeCount, accent: false },
          ].map((stat) => (
            <div key={stat.label} className="px-4 py-3" style={{ borderColor: 'var(--border-subtle)' }}>
              <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                {stat.label}
              </div>
              <div
                className="mt-1 font-mono text-2xl font-semibold tabular-nums"
                style={{ color: stat.accent ? 'var(--threat)' : 'var(--text-primary)' }}
              >
                {stat.value}
              </div>
            </div>
          ))}
        </div>

        {/* D3 Charts Row */}
        <div className="grid gap-6 lg:grid-cols-3">
          <section
            className="border p-5"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              Vulnerabilities by tactic
            </h2>
            <p className="mt-0.5 text-xs" style={{ color: 'var(--text-muted)' }}>
              Reachable CVEs per tactic · click a bar to isolate
            </p>
            <div className="mt-4 w-full overflow-x-auto">
              <svg ref={tacticSvgRef} className="w-full" />
            </div>
          </section>

          <section
            className="border p-5"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              Highest-leverage defenses
            </h2>
            <p className="mt-0.5 text-xs" style={{ color: 'var(--text-muted)' }}>
              ATT&amp;CK mitigations &amp; D3FEND controls ranked by disrupted CVEs
            </p>
            <div className="mt-4 w-full overflow-x-auto">
              <svg ref={defenseSvgRef} className="w-full" />
            </div>
          </section>

          <section
            className="border p-5"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              CVSS severity vs. KEV exploitation
            </h2>
            <p className="mt-0.5 text-xs" style={{ color: 'var(--text-muted)' }}>
              Solid fill = CISA KEV listed · faded fill = total CVEs
            </p>
            <div className="mt-4 w-full">
              <svg ref={severitySvgRef} className="w-full" />
            </div>
          </section>
        </div>

        {/* ATT&CK Matrix Strip */}
        <section
          className="border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3.5"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <div>
              <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
                ATT&amp;CK Tactic Matrix Coverage
              </h2>
              <p className="mt-0.5 text-xs" style={{ color: 'var(--text-muted)' }}>
                Enterprise, Mobile, and ICS techniques linked to the active vulnerability set. Select a technique to inspect its mitigation path.
              </p>
            </div>
          </div>
          <div className="overflow-x-auto p-4">
            <div className="flex min-w-max items-start gap-2.5">
              {matrixColumns.map(({ tactic, techs }) => (
                <div key={tactic.id} className="w-44 shrink-0">
                  <button
                    type="button"
                    onClick={() => onSelectTactic(tactic.id)}
                    className="mb-2 w-full border-b pb-2 text-left transition-opacity hover:opacity-80"
                    style={{ borderColor: 'var(--border-strong)' }}
                  >
                    <div className="font-mono text-[10px]" style={{ color: 'var(--text-muted)' }}>
                      {tactic.externalId} · {tactic.domain === 'ics' ? 'ICS' : tactic.domain}
                    </div>
                    <div className="mt-0.5 truncate text-xs font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {tactic.label}
                    </div>
                  </button>
                  <div className="space-y-1.5">
                    {techs.map(({ node, cveCount }) => (
                      <button
                        key={node.id}
                        type="button"
                        onClick={() => onInspectNode(node.id)}
                        className="block w-full border px-2.5 py-2 text-left transition-colors"
                        style={{
                          backgroundColor: cveCount > 0 ? 'var(--accent-subtle)' : 'var(--bg-canvas)',
                          borderColor: cveCount > 0 ? 'var(--border-strong)' : 'var(--border-subtle)',
                        }}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[10px]" style={{ color: 'var(--text-secondary)' }}>
                            {node.externalId}
                          </span>
                          <span
                            className="font-mono text-[10px] font-semibold tabular-nums"
                            style={{ color: cveCount >= 5 ? 'var(--danger)' : cveCount > 0 ? 'var(--text-primary)' : 'var(--text-muted)' }}
                          >
                            {cveCount} CVE
                          </span>
                        </div>
                        <div className="mt-0.5 line-clamp-2 text-[11px] leading-snug" style={{ color: 'var(--text-primary)' }}>
                          {node.label}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
