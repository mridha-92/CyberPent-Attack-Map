import * as d3 from 'd3';
import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react';
import type { MitigationTrace } from '../lib/graphUtils.ts';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { GraphEdge, GraphNode, NodeGroup, ThemeMode } from '../types/graph.ts';
import type { GraphCanvasHandle } from './CytoscapeCanvas.tsx';

interface ConstellationCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  theme: ThemeMode;
  showLabels: boolean;
  selectedNodeId: string | null;
  trace: MitigationTrace | null;
  onSelectNode: (nodeId: string | null) => void;
}

interface PositionedNode {
  id: string;
  data: GraphNode;
  ring: number;
  angle: number;
  x: number;
  y: number;
  radius: number;
  degree: number;
}

interface RingSpec {
  id: string;
  label: string;
  radius: number;
}

function getConstellationPalette(theme: ThemeMode) {
  if (theme === 'light') {
    return {
      bg: '#ffffff',
      orbit: 'rgba(15, 23, 42, 0.1)',
      orbitLabel: '#64748b',
      spoke: 'rgba(15, 23, 42, 0.06)',
      edge: 'rgba(100, 116, 139, 0.28)',
      edgeActive: '#1d4ed8',
      edgeHover: '#0f172a',
      trace: '#15803d',
      threat: '#b91c1c',
      label: '#09090b',
      labelMuted: '#475569',
      halo: '#ffffff',
      selectRing: '#09090b',
      coreCenter: 'rgba(15, 23, 42, 0.05)',
      coreStroke: 'rgba(15, 23, 42, 0.16)',
    };
  }
  if (theme === 'blueprint') {
    return {
      bg: '#081424',
      orbit: 'rgba(127, 162, 203, 0.2)',
      orbitLabel: '#7fa2cb',
      spoke: 'rgba(127, 162, 203, 0.1)',
      edge: 'rgba(127, 162, 203, 0.24)',
      edgeActive: '#d97706',
      edgeHover: '#eef6ff',
      trace: '#4ade80',
      threat: '#f87171',
      label: '#eef6ff',
      labelMuted: '#9dbde3',
      halo: '#081424',
      selectRing: '#fbbf24',
      coreCenter: 'rgba(127, 162, 203, 0.06)',
      coreStroke: 'rgba(127, 162, 203, 0.28)',
    };
  }
  return {
    bg: '#000000',
    orbit: 'rgba(255, 255, 255, 0.09)',
    orbitLabel: '#52525b',
    spoke: 'rgba(255, 255, 255, 0.045)',
    edge: 'rgba(161, 161, 170, 0.16)',
    edgeActive: '#3b82f6',
    edgeHover: '#ffffff',
    trace: '#22c55e',
    threat: '#ef4444',
    label: '#f4f4f5',
    labelMuted: '#a1a1aa',
    halo: '#000000',
    selectRing: '#ffffff',
    coreCenter: 'rgba(255, 255, 255, 0.025)',
    coreStroke: 'rgba(255, 255, 255, 0.14)',
  };
}

function getRingIndex(group: NodeGroup): number {
  if (group === 'tactic') return 1;
  if (group === 'technique' || group === 'subtechnique') return 2;
  if (group === 'cwe' || group === 'capec') return 3;
  return 4;
}

function computeConstellationLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  width: number,
  height: number
): { positioned: PositionedNode[]; posMap: Map<string, PositionedNode>; rings: RingSpec[]; sectorAngles: number[] } {
  const degreeMap = new Map<string, number>();
  const adjacency = new Map<string, string[]>();
  for (const n of nodes) adjacency.set(n.id, []);
  for (const e of edges) {
    degreeMap.set(e.source, (degreeMap.get(e.source) ?? 0) + 1);
    degreeMap.set(e.target, (degreeMap.get(e.target) ?? 0) + 1);
    adjacency.get(e.source)?.push(e.target);
    adjacency.get(e.target)?.push(e.source);
  }

  const base = Math.max(260, Math.min(width, height) * 0.44);
  const ringRadii = {
    1: Math.round(base * 0.27),
    2: Math.round(base * 0.54),
    3: Math.round(base * 0.78),
    4: Math.round(base * 1.03),
  };

  const rings: RingSpec[] = [
    { id: 'tactics', label: 'TACTICS', radius: ringRadii[1] },
    { id: 'techniques', label: 'TECHNIQUES', radius: ringRadii[2] },
    { id: 'weaknesses', label: 'CWE / CAPEC', radius: ringRadii[3] },
    { id: 'perimeter', label: 'CVEs · DEFENSES · ACTORS', radius: ringRadii[4] },
  ];

  // Ring 1: Tactics evenly distributed
  const tactics = [...nodes.filter((n) => n.group === 'tactic')].sort((a, b) =>
    a.externalId.localeCompare(b.externalId)
  );
  const angleMap = new Map<string, number>();
  const sectorAngles: number[] = [];

  tactics.forEach((n, i) => {
    const a = (i / Math.max(1, tactics.length)) * Math.PI * 2 - Math.PI / 2;
    angleMap.set(n.id, a);
    sectorAngles.push(a);
  });

  // Sort helper using circular mean of already-placed neighbors so connected nodes sit near each other
  const placeRing = (ringNodes: GraphNode[], startOffset: number, radius: number): PositionedNode[] => {
    if (ringNodes.length === 0) return [];
    const sorted = [...ringNodes].sort((a, b) => {
      const aNbrs = (adjacency.get(a.id) ?? []).filter((id) => angleMap.has(id));
      const bNbrs = (adjacency.get(b.id) ?? []).filter((id) => angleMap.has(id));
      const meanAngle = (nbrs: string[], fallbackGroup: string) => {
        if (nbrs.length === 0) return fallbackGroup.charCodeAt(0) * 0.1;
        const sx = nbrs.reduce((acc, id) => acc + Math.cos(angleMap.get(id)!), 0);
        const sy = nbrs.reduce((acc, id) => acc + Math.sin(angleMap.get(id)!), 0);
        return Math.atan2(sy, sx);
      };
      const ma = meanAngle(aNbrs, a.group);
      const mb = meanAngle(bNbrs, b.group);
      if (aNbrs.length === 0 && bNbrs.length === 0) {
        return a.group.localeCompare(b.group) || a.externalId.localeCompare(b.externalId);
      }
      return ma - mb;
    });

    return sorted.map((n, i) => {
      const angle = startOffset + (i / sorted.length) * Math.PI * 2;
      angleMap.set(n.id, angle);
      const deg = degreeMap.get(n.id) ?? 1;
      const epssBoost = n.group === 'cve' && typeof n.epss === 'number' ? n.epss * 3.2 : 0;
      const baseR = n.group === 'tactic' ? 7.5 : n.group === 'technique' ? 6.2 : n.group === 'cve' ? 5.2 : 5.0;
      const r = Math.min(baseR + Math.sqrt(deg) * 1.15 + epssBoost, 13.5);
      // Slight gentle stagger on very crowded outer ring so labels & dots breathe
      const radialOffset = sorted.length > 28 ? (i % 2 === 0 ? -12 : 12) : 0;
      const finalR = radius + radialOffset;
      return {
        id: n.id,
        data: n,
        ring: getRingIndex(n.group),
        angle,
        x: Math.cos(angle) * finalR,
        y: Math.sin(angle) * finalR,
        radius: r,
        degree: deg,
      };
    });
  };

  const ring1 = placeRing(tactics, -Math.PI / 2, ringRadii[1]);
  const ring2 = placeRing(
    nodes.filter((n) => n.group === 'technique' || n.group === 'subtechnique'),
    -Math.PI / 2 + 0.08,
    ringRadii[2]
  );
  const ring3 = placeRing(
    nodes.filter((n) => n.group === 'cwe' || n.group === 'capec'),
    -Math.PI / 2 + 0.16,
    ringRadii[3]
  );

  // Outer perimeter grouped in clean contiguous sectors: CVEs, Defenses (Mitigation/D3FEND), Actors/Software
  const outerCves = nodes
    .filter((n) => n.group === 'cve')
    .sort((a, b) => (Number(Boolean(b.kev)) - Number(Boolean(a.kev))) || (b.epss ?? 0) - (a.epss ?? 0));
  const outerDefenses = nodes
    .filter((n) => n.group === 'mitigation' || n.group === 'd3fend')
    .sort((a, b) => a.group.localeCompare(b.group) || a.externalId.localeCompare(b.externalId));
  const outerActors = nodes
    .filter((n) => n.group === 'group' || n.group === 'software')
    .sort((a, b) => a.group.localeCompare(b.group) || a.externalId.localeCompare(b.externalId));

  const outerOrdered = [...outerCves, ...outerDefenses, ...outerActors];
  const outerSpan = Math.PI * 2;
  const ring4: PositionedNode[] = outerOrdered.map((n, i) => {
    const angle = -Math.PI / 2 + (i / Math.max(1, outerOrdered.length)) * outerSpan;
    const deg = degreeMap.get(n.id) ?? 1;
    const epssBoost = n.group === 'cve' && typeof n.epss === 'number' ? n.epss * 3.0 : 0;
    const baseR = n.group === 'cve' ? 5.0 : n.group === 'mitigation' || n.group === 'd3fend' ? 5.2 : 5.4;
    const r = Math.min(baseR + Math.sqrt(deg) * 1.1 + epssBoost, 12.5);
    const stagger = outerOrdered.length > 26 ? (i % 2 === 0 ? -16 : 16) : 0;
    const finalR = ringRadii[4] + stagger;
    return {
      id: n.id,
      data: n,
      ring: 4,
      angle,
      x: Math.cos(angle) * finalR,
      y: Math.sin(angle) * finalR,
      radius: r,
      degree: deg,
    };
  });

  const positioned = [...ring1, ...ring2, ...ring3, ...ring4];
  const posMap = new Map(positioned.map((p) => [p.id, p]));
  return { positioned, posMap, rings, sectorAngles };
}

function buildCurvePath(s: PositionedNode, t: PositionedNode): string {
  // Subtle pull toward center creates clean architectural constellation arcs
  const pull = s.ring === t.ring ? 0.56 : 0.72;
  const mx = ((s.x + t.x) / 2) * pull;
  const my = ((s.y + t.y) / 2) * pull;
  return `M${s.x.toFixed(1)},${s.y.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${t.x.toFixed(1)},${t.y.toFixed(1)}`;
}

function getNodeFill(node: GraphNode, theme: ThemeMode): string {
  if (node.group === 'cve' && node.kev) {
    return theme === 'light' ? '#dc2626' : '#ef4444';
  }
  if (node.group === 'mitigation' || node.group === 'd3fend') {
    return node.group === 'd3fend' ? '#14b8a6' : '#22c55e';
  }
  return NODE_GROUP_META[node.group].color;
}

export const ConstellationCanvas = forwardRef<GraphCanvasHandle, ConstellationCanvasProps>(
  function ConstellationCanvas(
    { nodes, edges, theme, showLabels, selectedNodeId, trace, onSelectNode },
    ref
  ) {
    const svgRef = useRef<SVGSVGElement | null>(null);
    const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
    const rootGRef = useRef<d3.Selection<SVGGElement, unknown, null, undefined> | null>(null);
    const onSelectRef = useRef(onSelectNode);
    onSelectRef.current = onSelectNode;

    const [hoveredNode, setHoveredNode] = useState<PositionedNode | null>(null);
    const [layoutSeed, setLayoutSeed] = useState(0);
    const [viewportSize, setViewportSize] = useState({ width: 960, height: 680 });

    useEffect(() => {
      const svgEl = svgRef.current;
      if (!svgEl) return;
      const update = () => {
        const rect = svgEl.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          setViewportSize({ width: rect.width, height: rect.height });
        }
      };
      update();
      const ro = new ResizeObserver(update);
      ro.observe(svgEl);
      return () => ro.disconnect();
    }, []);

    const layout = useMemo(
      () => computeConstellationLayout(nodes, edges, viewportSize.width, viewportSize.height),
      // eslint-disable-next-line react-hooks/exhaustive-deps
      [nodes, edges, viewportSize.width, viewportSize.height, layoutSeed]
    );

    const computeFitTransform = () => {
      const maxR = (layout.rings[layout.rings.length - 1]?.radius ?? 260) + 74;
      const scale = Math.min(
        (viewportSize.width * 0.92) / (maxR * 2),
        (viewportSize.height * 0.92) / (maxR * 2),
        1.15
      );
      return d3.zoomIdentity
        .translate(viewportSize.width / 2, viewportSize.height / 2)
        .scale(Math.max(0.35, scale));
    };

    useImperativeHandle(ref, () => ({
      fit: () => {
        if (!svgRef.current || !zoomRef.current) return;
        d3.select(svgRef.current)
          .transition()
          .duration(260)
          .call(zoomRef.current.transform, computeFitTransform());
      },
      zoomIn: () => {
        if (!svgRef.current || !zoomRef.current) return;
        d3.select(svgRef.current).transition().duration(180).call(zoomRef.current.scaleBy, 1.3);
      },
      zoomOut: () => {
        if (!svgRef.current || !zoomRef.current) return;
        d3.select(svgRef.current).transition().duration(180).call(zoomRef.current.scaleBy, 0.77);
      },
      relayout: () => {
        setLayoutSeed((s) => s + 1);
      },
    }));

    // Build SVG scene once per layout/theme/label change
    useEffect(() => {
      const svgEl = svgRef.current;
      if (!svgEl) return;
      const p = getConstellationPalette(theme);
      const svg = d3.select(svgEl);
      svg.selectAll('*').remove();

      const g = svg.append('g').attr('class', 'constellation-root');
      rootGRef.current = g;

      const zoom = d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.28, 4.2])
        .on('zoom', (event) => {
          g.attr('transform', event.transform);
        });

      svg.call(zoom);
      zoomRef.current = zoom;
      svg.call(zoom.transform, computeFitTransform());

      svg.on('click', (event) => {
        if (event.target === svgEl) {
          onSelectRef.current(null);
        }
      });

      // Layer 1: Radial spokes and concentric orbital hairlines
      const guideLayer = g.append('g').attr('pointer-events', 'none');
      const outerR = layout.rings[layout.rings.length - 1]?.radius ?? 280;

      // Crosshair axes
      guideLayer
        .append('line')
        .attr('x1', -outerR - 38)
        .attr('x2', outerR + 38)
        .attr('y1', 0)
        .attr('y2', 0)
        .attr('stroke', p.spoke)
        .attr('stroke-width', 1);
      guideLayer
        .append('line')
        .attr('x1', 0)
        .attr('x2', 0)
        .attr('y1', -outerR - 38)
        .attr('y2', outerR + 38)
        .attr('stroke', p.spoke)
        .attr('stroke-width', 1);

      // Tactic sector rays
      layout.sectorAngles.forEach((a) => {
        guideLayer
          .append('line')
          .attr('x1', Math.cos(a) * (layout.rings[0].radius - 26))
          .attr('y1', Math.sin(a) * (layout.rings[0].radius - 26))
          .attr('x2', Math.cos(a) * (outerR + 24))
          .attr('y2', Math.sin(a) * (outerR + 24))
          .attr('stroke', p.spoke)
          .attr('stroke-width', 0.9);
      });

      // Concentric orbit circles
      layout.rings.forEach((ring, idx) => {
        guideLayer
          .append('circle')
          .attr('cx', 0)
          .attr('cy', 0)
          .attr('r', ring.radius)
          .attr('fill', 'none')
          .attr('stroke', p.orbit)
          .attr('stroke-width', idx === layout.rings.length - 1 ? 1.1 : 0.9)
          .attr('stroke-dasharray', idx === 1 || idx === 2 ? '3 5' : 'none');

        guideLayer
          .append('text')
          .attr('x', 0)
          .attr('y', -ring.radius + 11)
          .attr('text-anchor', 'middle')
          .attr('font-family', 'IBM Plex Mono, monospace')
          .attr('font-size', 8.5)
          .attr('letter-spacing', '0.14em')
          .attr('fill', p.orbitLabel)
          .text(ring.label);
      });

      // Quiet geometric core anchor
      guideLayer
        .append('circle')
        .attr('cx', 0)
        .attr('cy', 0)
        .attr('r', Math.max(22, layout.rings[0].radius * 0.42))
        .attr('fill', p.coreCenter)
        .attr('stroke', p.coreStroke)
        .attr('stroke-width', 1);

      guideLayer
        .append('text')
        .attr('x', 0)
        .attr('y', -3)
        .attr('text-anchor', 'middle')
        .attr('font-family', 'IBM Plex Mono, monospace')
        .attr('font-size', 10)
        .attr('font-weight', 600)
        .attr('fill', p.label)
        .text(`${nodes.length}`);

      guideLayer
        .append('text')
        .attr('x', 0)
        .attr('y', 10)
        .attr('text-anchor', 'middle')
        .attr('font-family', 'IBM Plex Mono, monospace')
        .attr('font-size', 7.5)
        .attr('letter-spacing', '0.12em')
        .attr('fill', p.orbitLabel)
        .text('NODES');

      // Layer 2: Curved constellation edges
      const validEdges = edges
        .map((e) => {
          const s = layout.posMap.get(e.source);
          const t = layout.posMap.get(e.target);
          return s && t ? { edge: e, s, t } : null;
        })
        .filter((x): x is { edge: GraphEdge; s: PositionedNode; t: PositionedNode } => x !== null);

      g.append('g')
        .attr('class', 'constellation-edges')
        .selectAll('path')
        .data(validEdges, (d) => (d as { edge: GraphEdge }).edge.id)
        .join('path')
        .attr('class', 'c-edge')
        .attr('d', (d) => buildCurvePath(d.s, d.t))
        .attr('fill', 'none')
        .attr('stroke', p.edge)
        .attr('stroke-width', 1)
        .attr('stroke-opacity', 0.85);

      // Layer 3: Nodes
      const nodeLayer = g
        .append('g')
        .attr('class', 'constellation-nodes')
        .selectAll<SVGGElement, PositionedNode>('g.c-node')
        .data(layout.positioned, (d) => d.id)
        .join('g')
        .attr('class', 'c-node')
        .attr('transform', (d) => `translate(${d.x.toFixed(1)},${d.y.toFixed(1)})`)
        .style('cursor', 'pointer')
        .on('mouseenter', (_event, d) => {
          setHoveredNode(d);
        })
        .on('mouseleave', () => {
          setHoveredNode(null);
        })
        .on('click', (event, d) => {
          event.stopPropagation();
          onSelectRef.current(d.id);
        })
        .on('dblclick', (event, d) => {
          event.stopPropagation();
          if (!svgRef.current || !zoomRef.current) return;
          const targetTransform = d3.zoomIdentity
            .translate(viewportSize.width / 2 - d.x * 1.9, viewportSize.height / 2 - d.y * 1.9)
            .scale(1.9);
          d3.select(svgRef.current).transition().duration(300).call(zoomRef.current.transform, targetTransform);
        });

      // KEV crimson perimeter halo ring (non-pulsing, crisp static indicator)
      nodeLayer
        .filter((d) => d.data.group === 'cve' && Boolean(d.data.kev))
        .append('circle')
        .attr('r', (d) => d.radius + 3.5)
        .attr('fill', 'none')
        .attr('stroke', p.threat)
        .attr('stroke-width', 1.1)
        .attr('stroke-opacity', 0.65);

      // Primary node dot
      nodeLayer
        .append('circle')
        .attr('class', 'c-dot')
        .attr('r', (d) => d.radius)
        .attr('fill', (d) => getNodeFill(d.data, theme))
        .attr('stroke', p.halo)
        .attr('stroke-width', 1.6);

      // Optional crisp labels
      if (showLabels) {
        nodeLayer
          .filter((d) => d.ring <= 2 || d.degree >= 3 || d.id === selectedNodeId)
          .append('text')
          .attr('class', 'c-label')
          .text((d) => {
            if (d.data.group === 'tactic') {
              return d.data.label.length > 18 ? `${d.data.label.slice(0, 17)}…` : d.data.label;
            }
            return d.data.externalId;
          })
          .attr('x', (d) => {
            if (d.ring === 1) return 0;
            const degRight = Math.cos(d.angle) >= 0;
            return degRight ? d.radius + 6 : -(d.radius + 6);
          })
          .attr('y', (d) => (d.ring === 1 ? d.radius + 11 : 3))
          .attr('text-anchor', (d) => {
            if (d.ring === 1) return 'middle';
            return Math.cos(d.angle) >= 0 ? 'start' : 'end';
          })
          .attr('font-family', 'IBM Plex Mono, monospace')
          .attr('font-size', (d) => (d.ring === 1 ? 9.5 : 8))
          .attr('font-weight', (d) => (d.ring === 1 ? 600 : 500))
          .attr('fill', (d) => (d.ring === 1 ? p.label : p.labelMuted))
          .attr('paint-order', 'stroke')
          .attr('stroke', p.halo)
          .attr('stroke-width', 3)
          .attr('stroke-linejoin', 'round')
          .attr('pointer-events', 'none');
      }
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [layout, edges, theme, showLabels, nodes.length]);

    // Apply instant hover / selection / mitigation trace highlights
    useEffect(() => {
      const g = rootGRef.current;
      if (!g) return;
      const p = getConstellationPalette(theme);

      const focusId = hoveredNode?.id ?? selectedNodeId;
      const activeTrace = trace && trace.nodeIds.size > 0 ? trace : null;

      const neighbors = new Set<string>();
      const activeEdges = new Set<string>();

      if (focusId && !activeTrace) {
        neighbors.add(focusId);
        for (const e of edges) {
          if (e.source === focusId || e.target === focusId) {
            neighbors.add(e.source);
            neighbors.add(e.target);
            activeEdges.add(e.id);
          }
        }
      }

      g.selectAll<SVGGElement, PositionedNode>('g.c-node').style('opacity', (d) => {
        if (activeTrace) return activeTrace.nodeIds.has(d.id) ? 1 : 0.14;
        if (focusId) return neighbors.has(d.id) ? 1 : 0.18;
        return 1;
      });

      g.selectAll<SVGCircleElement, PositionedNode>('circle.c-dot')
        .attr('stroke', (d) => {
          if (activeTrace && activeTrace.nodeIds.has(d.id)) return p.trace;
          if (d.id === selectedNodeId || d.id === hoveredNode?.id) return p.selectRing;
          return p.halo;
        })
        .attr('stroke-width', (d) => {
          if (d.id === selectedNodeId || d.id === hoveredNode?.id) return 2.5;
          if (activeTrace && activeTrace.nodeIds.has(d.id)) return 2.2;
          return 1.6;
        });

      g.selectAll<SVGPathElement, { edge: GraphEdge }>('path.c-edge')
        .attr('stroke', (d) => {
          if (activeTrace && activeTrace.edgeIds.has(d.edge.id)) return p.trace;
          if (activeEdges.has(d.edge.id)) return hoveredNode ? p.edgeHover : p.edgeActive;
          return p.edge;
        })
        .attr('stroke-width', (d) => {
          if (activeTrace && activeTrace.edgeIds.has(d.edge.id)) return 2.2;
          if (activeEdges.has(d.edge.id)) return 1.75;
          return 0.9;
        })
        .attr('stroke-opacity', (d) => {
          if (activeTrace) return activeTrace.edgeIds.has(d.edge.id) ? 0.95 : 0.06;
          if (focusId) return activeEdges.has(d.edge.id) ? 0.9 : 0.05;
          return 0.85;
        });
    }, [hoveredNode, selectedNodeId, trace, edges, theme]);

    return (
      <div className="relative h-full w-full overflow-hidden" style={{ backgroundColor: 'var(--bg-canvas)' }}>
        <svg
          ref={svgRef}
          className="graph-canvas-grid h-full w-full select-none"
          role="img"
          aria-label="Interactive radial constellation graph mapping CVEs, CWEs, CAPEC patterns, MITRE ATT&CK tactics and techniques, and defenses"
        />

        {/* Quiet corner readout on hover */}
        {hoveredNode && (
          <div
            className="pointer-events-none absolute top-3 left-3 max-w-xs border px-3 py-2 text-[11px]"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-primary)',
            }}
          >
            <div className="flex items-center justify-between gap-3 font-mono text-[10px]">
              <span style={{ color: getNodeFill(hoveredNode.data, theme) }}>
                {hoveredNode.data.externalId}
              </span>
              <span style={{ color: 'var(--text-muted)' }}>
                {NODE_GROUP_META[hoveredNode.data.group].shortLabel} · {hoveredNode.degree} links
              </span>
            </div>
            <div className="mt-1 font-medium leading-snug">{hoveredNode.data.label}</div>
            {(typeof hoveredNode.data.cvss === 'number' || typeof hoveredNode.data.epss === 'number' || hoveredNode.data.kev) && (
              <div className="mt-1.5 flex items-center gap-2 font-mono text-[10px] tabular-nums">
                {hoveredNode.data.kev && (
                  <span style={{ color: 'var(--threat)' }}>CISA KEV</span>
                )}
                {typeof hoveredNode.data.cvss === 'number' && (
                  <span style={{ color: 'var(--text-secondary)' }}>
                    CVSS {hoveredNode.data.cvss.toFixed(1)}
                  </span>
                )}
                {typeof hoveredNode.data.epss === 'number' && (
                  <span style={{ color: hoveredNode.data.epss >= 0.7 ? 'var(--threat)' : 'var(--text-secondary)' }}>
                    EPSS {(hoveredNode.data.epss * 100).toFixed(1)}%
                  </span>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }
);
