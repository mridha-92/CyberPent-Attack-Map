import { ArrowRight, ArrowUpRight, GitBranch, Layers, Orbit, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { AttackGraphData, GraphEdge, GraphNode, ThemeMode } from '../types/graph.ts';

interface OverviewViewProps {
  graph: AttackGraphData;
  nodes: GraphNode[];
  edges: GraphEdge[];
  theme: ThemeMode;
  onOpenMap: () => void;
  onOpenClassIndex: () => void;
  onOpenPlaybooks: () => void;
  onOpenAnalytics: () => void;
  onOpenTable: () => void;
  onOpenPipeline: () => void;
  onFocusNode: (nodeId: string) => void;
}

interface MiniNode {
  id: string;
  label: string;
  externalId: string;
  group: GraphNode['group'];
  kev?: boolean;
  x: number;
  y: number;
  r: number;
}

export function OverviewView({
  graph,
  nodes,
  edges,
  theme,
  onOpenMap,
  onOpenClassIndex,
  onOpenPlaybooks,
  onOpenAnalytics,
  onOpenTable,
  onOpenPipeline,
  onFocusNode,
}: OverviewViewProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const metrics = useMemo(() => {
    const cves = nodes.filter((n) => n.group === 'cve');
    return {
      cves: cves.length,
      kev: cves.filter((n) => n.kev).length,
      highEpss: cves.filter((n) => (n.epss ?? 0) >= 0.7).length,
      techniques: nodes.filter((n) => n.group === 'technique' || n.group === 'subtechnique').length,
      defenses: nodes.filter((n) => n.group === 'mitigation' || n.group === 'd3fend').length,
      cwes: nodes.filter((n) => n.group === 'cwe').length,
      edges: edges.length,
      syncedSources: graph.metadata.sources.filter((s) => s.status === 'synced').length,
      totalSources: graph.metadata.sources.length,
    };
  }, [nodes, edges, graph.metadata.sources]);

  // Compute compact deterministic radial constellation preview from live graph data
  const preview = useMemo(() => {
    const tactics = nodes.filter((n) => n.group === 'tactic').slice(0, 12);
    const techs = nodes.filter((n) => n.group === 'technique' || n.group === 'subtechnique').slice(0, 22);
    const outer = [
      ...nodes.filter((n) => n.group === 'cve' && n.kev).slice(0, 14),
      ...nodes.filter((n) => n.group === 'cve' && !n.kev).slice(0, 8),
      ...nodes.filter((n) => n.group === 'mitigation' || n.group === 'd3fend').slice(0, 12),
    ];

    const ringNodes: MiniNode[] = [];
    const place = (list: GraphNode[], radius: number, baseR: number, offset: number) => {
      list.forEach((n, i) => {
        const a = offset + (i / Math.max(1, list.length)) * Math.PI * 2;
        ringNodes.push({
          id: n.id,
          label: n.label,
          externalId: n.externalId,
          group: n.group,
          kev: n.kev,
          x: Math.cos(a) * radius,
          y: Math.sin(a) * radius,
          r: baseR,
        });
      });
    };

    place(tactics, 58, 4.6, -Math.PI / 2);
    place(techs, 110, 3.3, -Math.PI / 2 + 0.14);
    place(outer, 160, 3.0, -Math.PI / 2 + 0.08);

    const byId = new Map(ringNodes.map((n) => [n.id, n]));
    const visibleEdges = edges
      .filter((e) => byId.has(e.source) && byId.has(e.target))
      .slice(0, 110)
      .map((e) => ({ id: e.id, s: byId.get(e.source)!, t: byId.get(e.target)! }));

    return { nodes: ringNodes, edges: visibleEdges, hovered: hoveredId ? byId.get(hoveredId) ?? null : null };
  }, [nodes, edges, hoveredId]);

  const activeNeighborhood = useMemo(() => {
    const nSet = new Set<string>();
    const eSet = new Set<string>();
    if (!hoveredId) return { nSet, eSet };
    nSet.add(hoveredId);
    for (const e of preview.edges) {
      if (e.s.id === hoveredId || e.t.id === hoveredId) {
        nSet.add(e.s.id);
        nSet.add(e.t.id);
        eSet.add(e.id);
      }
    }
    return { nSet, eSet };
  }, [hoveredId, preview.edges]);

  const previewColors =
    theme === 'light'
      ? { orbit: 'rgba(15,23,42,0.1)', spoke: 'rgba(15,23,42,0.05)', edge: 'rgba(100,116,139,0.28)', active: '#1d4ed8', threat: '#dc2626', ok: '#15803d', label: '#09090b', muted: '#64748b' }
      : theme === 'blueprint'
      ? { orbit: 'rgba(127,162,203,0.22)', spoke: 'rgba(127,162,203,0.09)', edge: 'rgba(127,162,203,0.24)', active: '#d97706', threat: '#f87171', ok: '#4ade80', label: '#eef6ff', muted: '#7fa2cb' }
      : { orbit: 'rgba(255,255,255,0.09)', spoke: 'rgba(255,255,255,0.045)', edge: 'rgba(161,161,170,0.18)', active: '#3b82f6', threat: '#ef4444', ok: '#22c55e', label: '#f4f4f5', muted: '#71717a' };

  const nodeColor = (n: MiniNode) => {
    if (n.group === 'cve' && n.kev) return previewColors.threat;
    if (n.group === 'mitigation' || n.group === 'd3fend') return previewColors.ok;
    return NODE_GROUP_META[n.group].color;
  };

  return (
    <div
      className="h-full overflow-y-auto"
      style={{ backgroundColor: 'var(--bg-canvas)' }}
    >
      <div className="mx-auto flex max-w-[1380px] flex-col px-6 py-10 lg:px-10 lg:py-12">
        {/* 2-Column Minimalist Hero */}
        <section className="grid items-stretch gap-10 lg:grid-cols-[1.08fr_0.92fr]">
          <div className="flex flex-col justify-between py-2">
            <div>
              <div
                className="font-mono text-[11px] uppercase tracking-[0.14em]"
                style={{ color: 'var(--text-muted)' }}
              >
                {graph.metadata.attackVersion} · Enterprise · Mobile · ICS
              </div>

              <h1
                className="mt-4 text-4xl font-semibold leading-[1.08] tracking-[-0.03em] sm:text-5xl lg:text-[54px]"
                style={{
                  fontFamily: 'var(--font-display)',
                  color: 'var(--text-primary)',
                  textWrap: 'balance',
                }}
              >
                Every vulnerability mapped to ATT&amp;CK and defense.
              </h1>

              <p
                className="mt-5 max-w-xl text-[15px] leading-relaxed"
                style={{ color: 'var(--text-secondary)' }}
              >
                Explore disclosed CISA KEV and NVD vulnerabilities linked through CWE and CAPEC directly to MITRE ATT&amp;CK tactics, techniques, and D3FEND countermeasures—powered by a flat JSON graph pipeline.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={onOpenMap}
                  className="inline-flex h-10 items-center gap-2 whitespace-nowrap shrink-0 px-5 text-[13px] font-semibold transition-opacity hover:opacity-90 focus:outline-none focus-visible:ring-2"
                  style={{
                    backgroundColor: 'var(--cta-bg)',
                    color: 'var(--cta-fg)',
                  }}
                >
                  <span>Open Constellation Map</span>
                  <ArrowRight className="h-4 w-4" />
                </button>

                <button
                  type="button"
                  onClick={onOpenPlaybooks}
                  className="inline-flex h-10 items-center gap-1.5 whitespace-nowrap shrink-0 px-2 text-[13px] font-medium transition-colors hover:underline focus:outline-none"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  <span>Browse Playbooks</span>
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <div
              className="mt-10 flex flex-wrap items-center gap-x-5 gap-y-2 border-t pt-5 font-mono text-[11px]"
              style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
            >
              <span>CISA KEV</span>
              <span>NIST NVD 2.0</span>
              <span>FIRST EPSS</span>
              <span>MITRE CWE</span>
              <span>CAPEC</span>
              <span>D3FEND</span>
            </div>
          </div>

          {/* Right: Live Interactive Mini Radial Constellation */}
          <div
            className="relative flex min-h-[340px] flex-col justify-between border"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-subtle)',
            }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5 font-mono text-[11px]"
              style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
            >
              <span>CONSTELLATION PREVIEW</span>
              <span className="tabular-nums">
                {nodes.length} nodes · {edges.length} edges
              </span>
            </div>

            <div className="relative flex flex-1 items-center justify-center p-2">
              <svg
                viewBox="-205 -195 410 390"
                className="h-full max-h-[360px] w-full select-none"
                role="img"
                aria-label="Interactive preview of the MITRE ATT&CK radial constellation graph"
              >
                {/* Crosshair & orbital rings */}
                <line x1={-186} x2={186} y1={0} y2={0} stroke={previewColors.spoke} strokeWidth={1} />
                <line x1={0} x2={0} y1={-186} y2={186} stroke={previewColors.spoke} strokeWidth={1} />
                {[58, 110, 160].map((r, i) => (
                  <circle
                    key={r}
                    cx={0}
                    cy={0}
                    r={r}
                    fill="none"
                    stroke={previewColors.orbit}
                    strokeWidth={i === 2 ? 1.05 : 0.85}
                    strokeDasharray={i === 1 ? '3 5' : undefined}
                  />
                ))}

                {/* Curved links */}
                {preview.edges.map((e) => {
                  const mx = ((e.s.x + e.t.x) / 2) * 0.65;
                  const my = ((e.s.y + e.t.y) / 2) * 0.65;
                  const isActive = hoveredId ? activeNeighborhood.eSet.has(e.id) : false;
                  return (
                    <path
                      key={e.id}
                      d={`M${e.s.x.toFixed(1)},${e.s.y.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${e.t.x.toFixed(1)},${e.t.y.toFixed(1)}`}
                      fill="none"
                      stroke={isActive ? previewColors.active : previewColors.edge}
                      strokeWidth={isActive ? 1.4 : 0.75}
                      opacity={hoveredId ? (isActive ? 0.95 : 0.08) : 0.8}
                    />
                  );
                })}

                {/* Nodes */}
                {preview.nodes.map((n) => {
                  const isDim = hoveredId ? !activeNeighborhood.nSet.has(n.id) : false;
                  const fill = nodeColor(n);
                  return (
                    <g
                      key={n.id}
                      transform={`translate(${n.x.toFixed(1)},${n.y.toFixed(1)})`}
                      className="cursor-pointer"
                      style={{ opacity: isDim ? 0.18 : 1 }}
                      onMouseEnter={() => setHoveredId(n.id)}
                      onMouseLeave={() => setHoveredId(null)}
                      onClick={() => onFocusNode(n.id)}
                    >
                      {n.group === 'cve' && n.kev && (
                        <circle
                          r={n.r + 2.8}
                          fill="none"
                          stroke={previewColors.threat}
                          strokeWidth={0.9}
                          opacity={0.7}
                        />
                      )}
                      <circle r={n.r} fill={fill} />
                    </g>
                  );
                })}

                {/* Core label */}
                <text
                  x={0}
                  y={-2}
                  textAnchor="middle"
                  fontFamily="IBM Plex Mono, monospace"
                  fontSize={12}
                  fontWeight={600}
                  fill={previewColors.label}
                >
                  {nodes.length}
                </text>
                <text
                  x={0}
                  y={10}
                  textAnchor="middle"
                  fontFamily="IBM Plex Mono, monospace"
                  fontSize={7.5}
                  letterSpacing="0.14em"
                  fill={previewColors.muted}
                >
                  ENTITIES
                </text>
              </svg>

              {/* Subtle bottom status line inside preview */}
              <div
                className="pointer-events-none absolute inset-x-4 bottom-2.5 flex items-center justify-between font-mono text-[10px]"
                style={{ color: 'var(--text-muted)' }}
              >
                <span className="truncate pr-3" style={{ color: preview.hovered ? 'var(--text-primary)' : 'var(--text-muted)' }}>
                  {preview.hovered
                    ? `${preview.hovered.externalId} · ${preview.hovered.label}`
                    : 'Click any node to jump into the map'}
                </span>
                <span className="shrink-0">
                  <span style={{ color: previewColors.threat }}>KEV</span> · <span style={{ color: previewColors.ok }}>DEF</span>
                </span>
              </div>
            </div>
          </div>
        </section>

        {/* Flat Monochrome KPI Strip */}
        <section
          className="mt-10 grid grid-cols-2 divide-y border sm:grid-cols-3 sm:divide-y-0 lg:grid-cols-6 lg:divide-x"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
          }}
        >
          {[
            { label: 'Vulnerabilities', value: metrics.cves, color: 'var(--text-primary)' },
            { label: 'CISA KEV active', value: metrics.kev, color: 'var(--threat)' },
            { label: 'EPSS ≥ 70%', value: metrics.highEpss, color: 'var(--threat)' },
            { label: 'Mapped techniques', value: metrics.techniques, color: 'var(--text-primary)' },
            { label: 'Mitigations & D3FEND', value: metrics.defenses, color: 'var(--ok)' },
            { label: 'Graph relationships', value: metrics.edges, color: 'var(--text-primary)' },
          ].map((item) => (
            <div
              key={item.label}
              className="px-5 py-4"
              style={{ borderColor: 'var(--border-subtle)' }}
            >
              <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                {item.label}
              </div>
              <div
                className="mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight"
                style={{ color: item.color }}
              >
                {item.value}
              </div>
            </div>
          ))}
        </section>

        {/* Sharp 4-Tile Dark Bento Grid */}
        <section className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              title: 'Constellation Map',
              subtitle: 'Radial orbital network linking tactics, techniques, weaknesses, CVEs, and defenses.',
              meta: `${metrics.edges} links`,
              icon: Orbit,
              onClick: onOpenMap,
            },
            {
              title: 'Class Index',
              subtitle: 'Group vulnerabilities by CWE weakness class, ATT&CK tactic, or domain sorted by EPSS.',
              meta: `${metrics.cwes} CWEs`,
              icon: Layers,
              onClick: onOpenClassIndex,
            },
            {
              title: 'Defense Playbooks',
              subtitle: 'Prioritized ATT&CK mitigations and D3FEND controls ranked by disrupted CVE volume.',
              meta: `${metrics.defenses} controls`,
              icon: ShieldCheck,
              onClick: onOpenPlaybooks,
            },
            {
              title: 'Flat JSON & Pipeline',
              subtitle: 'Trigger live multi-source sync, import JSON or CSV feeds, or inspect the CI workflow.',
              meta: `${metrics.syncedSources}/${metrics.totalSources} feeds`,
              icon: GitBranch,
              onClick: onOpenPipeline,
            },
          ].map((tile) => {
            const Icon = tile.icon;
            return (
              <button
                key={tile.title}
                type="button"
                onClick={tile.onClick}
                className="group flex flex-col justify-between border p-5 text-left transition-colors focus:outline-none focus-visible:ring-2"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.borderColor = 'var(--border-strong)';
                  e.currentTarget.style.backgroundColor = 'var(--bg-elevated)';
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.borderColor = 'var(--border-subtle)';
                  e.currentTarget.style.backgroundColor = 'var(--bg-surface)';
                }}
              >
                <div>
                  <div className="flex items-center justify-between">
                    <Icon className="h-4 w-4" style={{ color: 'var(--text-secondary)' }} />
                    <span
                      className="font-mono text-[10px] tabular-nums"
                      style={{ color: 'var(--text-muted)' }}
                    >
                      {tile.meta}
                    </span>
                  </div>
                  <h2
                    className="mt-4 text-[15px] font-semibold tracking-tight"
                    style={{ fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}
                  >
                    {tile.title}
                  </h2>
                  <p className="mt-1.5 text-[12.5px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
                    {tile.subtitle}
                  </p>
                </div>

                <div
                  className="mt-5 inline-flex items-center gap-1 font-mono text-[11px] font-medium"
                  style={{ color: 'var(--text-muted)' }}
                >
                  <span className="group-hover:underline">Open view</span>
                  <ArrowRight className="h-3 w-3 transition-transform group-hover:translate-x-0.5" />
                </div>
              </button>
            );
          })}
        </section>

        {/* Quiet secondary row linking Table & Analytics Matrix */}
        <section
          className="mt-6 flex flex-wrap items-center justify-between gap-4 border-t pt-5 text-xs"
          style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
        >
          <span className="font-mono tabular-nums">
            Snapshot: {graph.metadata.pipelineMode} · Updated{' '}
            {new Date(graph.metadata.generatedAt).toLocaleDateString()}
          </span>
          <div className="flex items-center gap-5">
            <button
              type="button"
              onClick={onOpenTable}
              className="hover:underline"
              style={{ color: 'var(--text-secondary)' }}
            >
              Inspect Data Table
            </button>
            <button
              type="button"
              onClick={onOpenAnalytics}
              className="hover:underline"
              style={{ color: 'var(--text-secondary)' }}
            >
              Analytics &amp; Tactic Matrix
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
