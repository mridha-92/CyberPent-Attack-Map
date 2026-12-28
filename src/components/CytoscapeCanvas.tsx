import cytoscape, { type Core, type ElementDefinition, type LayoutOptions } from 'cytoscape';
import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react';
import type { MitigationTrace } from '../lib/graphUtils.ts';
import { NODE_GROUP_META } from '../lib/mitreCrosswalk.ts';
import type { CytoscapeLayoutMode, GraphEdge, GraphNode, ThemeMode } from '../types/graph.ts';

export interface GraphCanvasHandle {
  fit: () => void;
  zoomIn: () => void;
  zoomOut: () => void;
  relayout: () => void;
}

interface CytoscapeCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  theme: ThemeMode;
  layoutMode: CytoscapeLayoutMode;
  showLabels: boolean;
  selectedNodeId: string | null;
  trace: MitigationTrace | null;
  onSelectNode: (nodeId: string | null) => void;
}

function getThemeColors(theme: ThemeMode) {
  if (theme === 'light') {
    return {
      label: '#111827',
      halo: '#f6f8fa',
      edge: '#94a3b8',
      edgeActive: '#1d4ed8',
      selectionBorder: '#111827',
      traceBorder: '#15803d',
      dimOpacity: 0.16,
    };
  }
  if (theme === 'blueprint') {
    return {
      label: '#ecf4ff',
      halo: '#0b192c',
      edge: '#376496',
      edgeActive: '#f59e0b',
      selectionBorder: '#fbbf24',
      traceBorder: '#4ade80',
      dimOpacity: 0.15,
    };
  }
  return {
    label: '#f4f4f5',
    halo: '#000000',
    edge: '#272730',
    edgeActive: '#3b82f6',
    selectionBorder: '#ffffff',
    traceBorder: '#22c55e',
    dimOpacity: 0.14,
  };
}

function getLayoutConfig(mode: CytoscapeLayoutMode, nodes: GraphNode[]): LayoutOptions {
  if (mode === 'hierarchy') {
    const roots = nodes.filter((n) => n.group === 'cve').map((n) => `#${CSS.escape(n.id)}`);
    return {
      name: 'breadthfirst',
      directed: true,
      padding: 40,
      spacingFactor: 1.25,
      avoidOverlap: true,
      animate: false,
      ...(roots.length > 0 && roots.length < 30 ? { roots: roots.slice(0, 12).join(', ') } : {}),
    } as LayoutOptions;
  }
  if (mode === 'concentric') {
    return {
      name: 'concentric',
      padding: 40,
      avoidOverlap: true,
      minNodeSpacing: 26,
      animate: false,
      concentric: (node) => {
        const g = node.data('group');
        if (g === 'technique' || g === 'subtechnique') return 5;
        if (g === 'capec' || g === 'cwe') return 4;
        if (g === 'cve') return 3;
        if (g === 'mitigation' || g === 'd3fend') return 2;
        return 1;
      },
      levelWidth: () => 1,
    } as LayoutOptions;
  }
  if (mode === 'grid') {
    return {
      name: 'grid',
      padding: 40,
      avoidOverlap: true,
      animate: false,
      condense: false,
    } as LayoutOptions;
  }
  return {
    name: 'cose',
    padding: 42,
    animate: false,
    nodeRepulsion: () => 9500,
    idealEdgeLength: () => 95,
    edgeElasticity: () => 100,
    gravity: 0.45,
    numIter: 420,
    randomize: false,
  } as LayoutOptions;
}

function mapShape(group: GraphNode['group']): string {
  return NODE_GROUP_META[group]?.shape ?? 'ellipse';
}

export const CytoscapeCanvas = forwardRef<GraphCanvasHandle, CytoscapeCanvasProps>(
  function CytoscapeCanvas(
    { nodes, edges, theme, layoutMode, showLabels, selectedNodeId, trace, onSelectNode },
    ref
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const cyRef = useRef<Core | null>(null);
    const onSelectRef = useRef(onSelectNode);
    onSelectRef.current = onSelectNode;

    const palette = getThemeColors(theme);

    useImperativeHandle(ref, () => ({
      fit: () => {
        cyRef.current?.fit(undefined, 36);
      },
      zoomIn: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.zoom({
          level: Math.min(cy.zoom() * 1.25, 3.2),
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
      },
      zoomOut: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.zoom({
          level: Math.max(cy.zoom() * 0.8, 0.25),
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
      },
      relayout: () => {
        const cy = cyRef.current;
        if (!cy) return;
        const layout = cy.layout(getLayoutConfig(layoutMode, nodes));
        layout.run();
        cy.fit(undefined, 36);
      },
    }));

    // Initialize & update graph elements
    useEffect(() => {
      if (!containerRef.current) return;

      const degreeMap = new Map<string, number>();
      for (const e of edges) {
        degreeMap.set(e.source, (degreeMap.get(e.source) ?? 0) + 1);
        degreeMap.set(e.target, (degreeMap.get(e.target) ?? 0) + 1);
      }

      const elements: ElementDefinition[] = [
        ...nodes.map((n) => {
          const deg = degreeMap.get(n.id) ?? 1;
          const baseSize = n.group === 'technique' || n.group === 'tactic' ? 30 : n.group === 'cve' ? 28 : 24;
          const size = Math.min(baseSize + Math.sqrt(deg) * 4.5, 48);
          return {
            data: {
              id: n.id,
              label:
                n.group === 'cve'
                  ? n.externalId
                  : `${n.externalId} · ${n.label.length > 26 ? `${n.label.slice(0, 24)}…` : n.label}`,
              group: n.group,
              color: NODE_GROUP_META[n.group].color,
              shape: mapShape(n.group),
              size,
              kev: n.kev ? 1 : 0,
            },
          };
        }),
        ...edges.map((e) => ({
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.label,
            relationship: e.relationship,
          },
        })),
      ];

      if (cyRef.current) {
        cyRef.current.destroy();
      }

      const cy = cytoscape({
        container: containerRef.current,
        elements,
        minZoom: 0.2,
        maxZoom: 3.5,
        wheelSensitivity: 0.28,
        style: [
          {
            selector: 'node',
            style: {
              'background-color': 'data(color)',
              shape: 'data(shape)' as never,
              width: 'data(size)',
              height: 'data(size)',
              label: showLabels ? 'data(label)' : '',
              color: palette.label,
              'font-family': 'IBM Plex Mono, Public Sans, sans-serif',
              'font-size': 9.5,
              'font-weight': 500,
              'text-valign': 'bottom',
              'text-margin-y': 5,
              'text-outline-color': palette.halo,
              'text-outline-width': 2.5,
              'text-max-width': '130px',
              'text-wrap': 'ellipsis',
              'border-width': 1.5,
              'border-color': palette.halo,
              'transition-property': 'opacity, border-width, border-color',
              'transition-duration': 150,
            },
          },
          {
            selector: 'edge',
            style: {
              width: 1.25,
              'line-color': palette.edge,
              'target-arrow-color': palette.edge,
              'target-arrow-shape': 'triangle',
              'arrow-scale': 0.72,
              'curve-style': 'bezier',
              opacity: 0.72,
              'transition-property': 'opacity, line-color, width',
              'transition-duration': 150,
            },
          },
          {
            selector: 'node:selected',
            style: {
              'border-width': 3,
              'border-color': palette.selectionBorder,
              'z-index': 99,
            },
          },
          {
            selector: '.highlighted',
            style: {
              opacity: 1,
              'border-width': 2.5,
              'border-color': palette.selectionBorder,
              'z-index': 50,
            },
          },
          {
            selector: '.trace-node',
            style: {
              opacity: 1,
              'border-width': 3,
              'border-color': palette.traceBorder,
              'z-index': 80,
            },
          },
          {
            selector: '.trace-edge',
            style: {
              opacity: 1,
              width: 2.6,
              'line-color': palette.traceBorder,
              'target-arrow-color': palette.traceBorder,
              'z-index': 70,
            },
          },
          {
            selector: '.active-edge',
            style: {
              opacity: 0.95,
              width: 2.2,
              'line-color': palette.edgeActive,
              'target-arrow-color': palette.edgeActive,
              'z-index': 40,
            },
          },
          {
            selector: '.dimmed',
            style: {
              opacity: palette.dimOpacity,
            },
          },
        ],
        layout: getLayoutConfig(layoutMode, nodes),
      });

      cy.on('tap', 'node', (evt) => {
        onSelectRef.current(evt.target.id());
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy) {
          onSelectRef.current(null);
        }
      });

      cy.on('dbltap', 'node', (evt) => {
        const hood = evt.target.closedNeighborhood();
        cy.animate({ fit: { eles: hood, padding: 80 }, duration: 220 });
      });

      cy.fit(undefined, 36);
      cyRef.current = cy;

      return () => {
        cy.destroy();
        cyRef.current = null;
      };
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [nodes, edges, layoutMode]);

    // Update theme & label styling dynamically without resetting layout positions
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;
      const p = getThemeColors(theme);
      cy.style()
        .selector('node')
        .style({
          label: showLabels ? 'data(label)' : '',
          color: p.label,
          'text-outline-color': p.halo,
          'border-color': p.halo,
        })
        .selector('edge')
        .style({
          'line-color': p.edge,
          'target-arrow-color': p.edge,
        })
        .selector('node:selected')
        .style({
          'border-color': p.selectionBorder,
        })
        .selector('.highlighted')
        .style({
          'border-color': p.selectionBorder,
        })
        .selector('.trace-node')
        .style({
          'border-color': p.traceBorder,
        })
        .selector('.trace-edge')
        .style({
          'line-color': p.traceBorder,
          'target-arrow-color': p.traceBorder,
        })
        .selector('.active-edge')
        .style({
          'line-color': p.edgeActive,
          'target-arrow-color': p.edgeActive,
        })
        .selector('.dimmed')
        .style({
          opacity: p.dimOpacity,
        })
        .update();
    }, [theme, showLabels]);

    // Apply selection and mitigation path trace highlights
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;

      cy.batch(() => {
        cy.elements().removeClass('dimmed highlighted active-edge trace-node trace-edge');
        cy.nodes().unselect();

        if (trace && trace.nodeIds.size > 0) {
          cy.elements().addClass('dimmed');
          trace.nodeIds.forEach((id) => {
            cy.getElementById(id).removeClass('dimmed').addClass('trace-node');
          });
          trace.edgeIds.forEach((id) => {
            cy.getElementById(id).removeClass('dimmed').addClass('trace-edge');
          });
          if (selectedNodeId) {
            cy.getElementById(selectedNodeId).select();
          }
          return;
        }

        if (selectedNodeId) {
          const target = cy.getElementById(selectedNodeId);
          if (target.nonempty()) {
            const hood = target.closedNeighborhood();
            cy.elements().difference(hood).addClass('dimmed');
            target.select();
            hood.nodes().addClass('highlighted');
            hood.edges().addClass('active-edge');
          }
        }
      });
    }, [selectedNodeId, trace]);

    return (
      <div
        ref={containerRef}
        className="graph-canvas-grid h-full w-full"
        role="img"
        aria-label="Interactive Cytoscape network graph of vulnerabilities mapped to MITRE ATT&CK techniques and mitigations"
      />
    );
  }
);
