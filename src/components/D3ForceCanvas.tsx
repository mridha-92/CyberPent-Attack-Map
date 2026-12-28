import * as d3 from 'd3';
import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react';
import type { MitigationTrace } from '../lib/graphUtils.ts';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { GraphEdge, GraphNode, ThemeMode } from '../types/graph.ts';
import type { GraphCanvasHandle } from './CytoscapeCanvas.tsx';

interface D3ForceCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  theme: ThemeMode;
  showLabels: boolean;
  selectedNodeId: string | null;
  trace: MitigationTrace | null;
  onSelectNode: (nodeId: string | null) => void;
}

interface SimNode extends d3.SimulationNodeDatum {
  id: string;
  data: GraphNode;
  degree: number;
  radius: number;
}

interface SimLink extends d3.SimulationLinkDatum<SimNode> {
  id: string;
  source: SimNode | string;
  target: SimNode | string;
  label: string;
}

function getD3Palette(theme: ThemeMode) {
  if (theme === 'light') {
    return {
      edge: '#94a3b8',
      activeEdge: '#1d4ed8',
      trace: '#15803d',
      label: '#111827',
      halo: '#f6f8fa',
      ring: '#111827',
    };
  }
  if (theme === 'blueprint') {
    return {
      edge: '#376496',
      activeEdge: '#f59e0b',
      trace: '#4ade80',
      label: '#ecf4ff',
      halo: '#0b192c',
      ring: '#fbbf24',
    };
  }
  return {
    edge: '#272730',
    activeEdge: '#3b82f6',
    trace: '#22c55e',
    label: '#f4f4f5',
    halo: '#000000',
    ring: '#ffffff',
  };
}

function nodeSymbolPath(group: GraphNode['group'], r: number): string {
  switch (group) {
    case 'cve':
      return `M0,${-r * 1.15} L${r * 1.15},0 L0,${r * 1.15} L${-r * 1.15},0 Z`;
    case 'cwe':
      return `M${-r},${-r} L${r},${-r} L${r},${r} L${-r},${r} Z`;
    case 'capec':
      return `M0,${-r * 1.2} L${r * 1.1},${r * 0.9} L${-r * 1.1},${r * 0.9} Z`;
    case 'mitigation':
      return `M0,${-r * 1.15} L${r * 1.1},${-r * 0.3} L${r * 0.7},${r * 1.05} L${-r * 0.7},${r * 1.05} L${-r * 1.1},${-r * 0.3} Z`;
    case 'd3fend':
      return `M${-r},${-r * 0.85} L${r * 0.45},${-r * 0.85} L${r * 1.2},0 L${r * 0.45},${r * 0.85} L${-r},${r * 0.85} Z`;
    case 'tactic':
      return `M${-r * 0.6},${-r} L${r * 0.6},${-r} L${r * 1.15},0 L${r * 0.6},${r} L${-r * 0.6},${r} L${-r * 1.15},0 Z`;
    case 'group': {
      const pts: string[] = [];
      for (let i = 0; i < 8; i++) {
        const a = (Math.PI / 4) * i + Math.PI / 8;
        pts.push(`${i === 0 ? 'M' : 'L'}${(Math.cos(a) * r * 1.1).toFixed(1)},${(Math.sin(a) * r * 1.1).toFixed(1)}`);
      }
      return `${pts.join(' ')} Z`;
    }
    case 'software':
      return `M${-r * 1.1},${-r * 0.85} L${r * 1.1},${-r * 0.85} L0,${r * 1.1} Z`;
    default:
      return d3.symbol(d3.symbolCircle, Math.PI * r * r)() ?? '';
  }
}

export const D3ForceCanvas = forwardRef<GraphCanvasHandle, D3ForceCanvasProps>(
  function D3ForceCanvas(
    { nodes, edges, theme, showLabels, selectedNodeId, trace, onSelectNode },
    ref
  ) {
    const svgRef = useRef<SVGSVGElement | null>(null);
    const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
    const simRef = useRef<d3.Simulation<SimNode, SimLink> | null>(null);
    const onSelectRef = useRef(onSelectNode);
    onSelectRef.current = onSelectNode;

    useImperativeHandle(ref, () => ({
      fit: () => {
        if (!svgRef.current || !zoomRef.current) return;
        d3.select(svgRef.current)
          .transition()
          .duration(220)
          .call(zoomRef.current.transform, d3.zoomIdentity);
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
        simRef.current?.alpha(0.85).restart();
      },
    }));

    useEffect(() => {
      const svgEl = svgRef.current;
      if (!svgEl) return;

      const width = svgEl.clientWidth || 960;
      const height = svgEl.clientHeight || 640;
      const p = getD3Palette(theme);

      const degreeMap = new Map<string, number>();
      for (const e of edges) {
        degreeMap.set(e.source, (degreeMap.get(e.source) ?? 0) + 1);
        degreeMap.set(e.target, (degreeMap.get(e.target) ?? 0) + 1);
      }

      const simNodes: SimNode[] = nodes.map((n) => {
        const degree = degreeMap.get(n.id) ?? 1;
        return {
          id: n.id,
          data: n,
          degree,
          radius: Math.min(8 + Math.sqrt(degree) * 2.2, 18),
        };
      });

      const simLinks: SimLink[] = edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
      }));

      const svg = d3.select(svgEl);
      svg.selectAll('*').remove();

      const defs = svg.append('defs');
      defs
        .append('marker')
        .attr('id', 'd3-arrow-default')
        .attr('viewBox', '0 -4 8 8')
        .attr('refX', 18)
        .attr('refY', 0)
        .attr('markerWidth', 5.5)
        .attr('markerHeight', 5.5)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-4L8,0L0,4')
        .attr('fill', p.edge);

      defs
        .append('marker')
        .attr('id', 'd3-arrow-trace')
        .attr('viewBox', '0 -4 8 8')
        .attr('refX', 18)
        .attr('refY', 0)
        .attr('markerWidth', 6)
        .attr('markerHeight', 6)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-4L8,0L0,4')
        .attr('fill', p.trace);

      const container = svg.append('g').attr('class', 'd3-graph-layer');

      const zoom = d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.22, 3.8])
        .on('zoom', (event) => {
          container.attr('transform', event.transform);
        });
      svg.call(zoom);
      zoomRef.current = zoom;

      svg.on('click', (event) => {
        if (event.target === svgEl) {
          onSelectRef.current(null);
        }
      });

      const simulation = d3
        .forceSimulation<SimNode>(simNodes)
        .force(
          'link',
          d3
            .forceLink<SimNode, SimLink>(simLinks)
            .id((d) => d.id)
            .distance(78)
            .strength(0.35)
        )
        .force('charge', d3.forceManyBody().strength(-240))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force(
          'collide',
          d3.forceCollide<SimNode>().radius((d) => d.radius + 14)
        );
      simRef.current = simulation;

      const link = container
        .append('g')
        .selectAll('line')
        .data(simLinks)
        .join('line')
        .attr('class', 'd3-link')
        .attr('stroke', p.edge)
        .attr('stroke-width', 1.2)
        .attr('stroke-opacity', 0.65)
        .attr('marker-end', 'url(#d3-arrow-default)');

      const nodeG = container
        .append('g')
        .selectAll<SVGGElement, SimNode>('g')
        .data(simNodes)
        .join('g')
        .attr('class', 'd3-node')
        .style('cursor', 'pointer')
        .on('click', (event, d) => {
          event.stopPropagation();
          onSelectRef.current(d.id);
        })
        .call(
          d3
            .drag<SVGGElement, SimNode>()
            .on('start', (event, d) => {
              if (!event.active) simulation.alphaTarget(0.25).restart();
              d.fx = d.x;
              d.fy = d.y;
            })
            .on('drag', (event, d) => {
              d.fx = event.x;
              d.fy = event.y;
            })
            .on('end', (event, d) => {
              if (!event.active) simulation.alphaTarget(0);
              d.fx = null;
              d.fy = null;
            })
        );

      nodeG
        .append('path')
        .attr('class', 'd3-shape')
        .attr('d', (d) => nodeSymbolPath(d.data.group, d.radius))
        .attr('fill', (d) => NODE_GROUP_META[d.data.group].color)
        .attr('stroke', p.halo)
        .attr('stroke-width', 1.6);

      nodeG
        .append('title')
        .text((d) => `${d.data.externalId} — ${d.data.label} (${NODE_GROUP_META[d.data.group].shortLabel})`);

      if (showLabels) {
        nodeG
          .append('text')
          .text((d) =>
            d.data.group === 'cve'
              ? d.data.externalId
              : `${d.data.externalId} ${d.data.label.length > 18 ? `${d.data.label.slice(0, 17)}…` : d.data.label}`
          )
          .attr('x', 0)
          .attr('y', (d) => d.radius + 12)
          .attr('text-anchor', 'middle')
          .attr('font-family', 'IBM Plex Mono, Public Sans, sans-serif')
          .attr('font-size', 9)
          .attr('fill', p.label)
          .attr('paint-order', 'stroke')
          .attr('stroke', p.halo)
          .attr('stroke-width', 3)
          .attr('stroke-linejoin', 'round');
      }

      simulation.on('tick', () => {
        link
          .attr('x1', (d) => (d.source as SimNode).x ?? 0)
          .attr('y1', (d) => (d.source as SimNode).y ?? 0)
          .attr('x2', (d) => (d.target as SimNode).x ?? 0)
          .attr('y2', (d) => (d.target as SimNode).y ?? 0);

        nodeG.attr('transform', (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
      });

      return () => {
        simulation.stop();
        simRef.current = null;
      };
    }, [nodes, edges, theme, showLabels]);

    // Update selection & trace highlight styles
    useEffect(() => {
      const svgEl = svgRef.current;
      if (!svgEl) return;
      const svg = d3.select(svgEl);
      const p = getD3Palette(theme);

      const neighbors = new Set<string>();
      const activeLinks = new Set<string>();
      if (selectedNodeId && !trace) {
        neighbors.add(selectedNodeId);
        for (const e of edges) {
          if (e.source === selectedNodeId || e.target === selectedNodeId) {
            neighbors.add(e.source);
            neighbors.add(e.target);
            activeLinks.add(e.id);
          }
        }
      }

      svg
        .selectAll<SVGGElement, SimNode>('.d3-node')
        .transition()
        .duration(140)
        .style('opacity', (d) => {
          if (trace) return trace.nodeIds.has(d.id) ? 1 : 0.14;
          if (selectedNodeId) return neighbors.has(d.id) ? 1 : 0.16;
          return 1;
        });

      svg
        .selectAll<SVGPathElement, SimNode>('.d3-shape')
        .attr('stroke', (d) => {
          if (trace && trace.nodeIds.has(d.id)) return p.trace;
          if (d.id === selectedNodeId) return p.ring;
          return p.halo;
        })
        .attr('stroke-width', (d) => {
          if (d.id === selectedNodeId) return 2.8;
          if (trace && trace.nodeIds.has(d.id)) return 2.4;
          return 1.5;
        });

      svg
        .selectAll<SVGLineElement, SimLink>('.d3-link')
        .transition()
        .duration(140)
        .attr('stroke', (d) => {
          if (trace && trace.edgeIds.has(d.id)) return p.trace;
          if (activeLinks.has(d.id)) return p.activeEdge;
          return p.edge;
        })
        .attr('stroke-width', (d) => {
          if (trace && trace.edgeIds.has(d.id)) return 2.5;
          if (activeLinks.has(d.id)) return 2;
          return 1.2;
        })
        .attr('stroke-opacity', (d) => {
          if (trace) return trace.edgeIds.has(d.id) ? 1 : 0.1;
          if (selectedNodeId) return activeLinks.has(d.id) ? 0.95 : 0.12;
          return 0.65;
        })
        .attr('marker-end', (d) =>
          trace && trace.edgeIds.has(d.id) ? 'url(#d3-arrow-trace)' : 'url(#d3-arrow-default)'
        );
    }, [selectedNodeId, trace, edges, theme]);

    return (
      <svg
        ref={svgRef}
        className="graph-canvas-grid h-full w-full select-none"
        role="img"
        aria-label="Interactive D3 force-directed network graph of vulnerabilities mapped to MITRE ATT&CK techniques"
      />
    );
  }
);
