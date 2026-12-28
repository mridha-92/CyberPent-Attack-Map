import * as d3 from 'd3';
import { Minus, Plus, RotateCcw } from 'lucide-react';
import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react';
import { computeRadialLayout } from '../lib/radialLayout.ts';
import type {
  AttackMapDataset,
  MapDomain,
  MapLens,
  SelectedEntityRef,
} from '../types/attackMap.ts';

export interface RadialMapHandle {
  resetView: () => void;
  focusEntity: (ref: SelectedEntityRef) => void;
}

export interface ExternalMapHighlight {
  label: string;
  subLabel: string;
  techIds: ReadonlySet<string>;
  dashed: boolean;
}

interface RadialMapSvgProps {
  dataset: AttackMapDataset;
  domain: MapDomain;
  lens: MapLens;
  kevOnly: boolean;
  kevTechIds: Set<string>;
  selected: SelectedEntityRef | null;
  externalHighlight?: ExternalMapHighlight | null;
  particlesEnabled: boolean;
  onSelect: (ref: SelectedEntityRef | null) => void;
}

interface TracedEdge {
  key: string;
  techId: string;
  techName: string;
  tacticId: string;
  reliability: 'official' | 'inferred';
  via: string[];
  pathD: string;
  endX: number;
  endY: number;
  delayMs: number;
}

export const RadialMapSvg = forwardRef<RadialMapHandle, RadialMapSvgProps>(
  function RadialMapSvg(
    {
      dataset,
      domain,
      lens,
      kevOnly,
      kevTechIds,
      selected,
      externalHighlight,
      particlesEnabled,
      onSelect,
    },
    ref
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const svgRef = useRef<SVGSVGElement | null>(null);
    const zoomGRef = useRef<SVGGElement | null>(null);
    const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

    const [size, setSize] = useState<{ w: number; h: number }>({ w: 1120, h: 680 });
    const [hovered, setHovered] = useState<SelectedEntityRef | null>(null);
    const [cursor, setCursor] = useState<{ x: number; y: number } | null>(null);
    const [pulseTacticId, setPulseTacticId] = useState<string | null>(null);

    // Observe real pixel container size so SVG coordinates map ~1:1 and resize smoothly
    useEffect(() => {
      const el = containerRef.current;
      if (!el) return;
      const update = () => {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          setSize({ w: Math.round(rect.width), h: Math.round(rect.height) });
        }
      };
      update();
      const ro = new ResizeObserver(update);
      ro.observe(el);
      return () => ro.disconnect();
    }, []);

    const selectedGroupId = selected?.kind === 'group' ? selected.id : null;

    const geometry = useMemo(
      () =>
        computeRadialLayout({
          dataset,
          domain,
          lens,
          kevTechIds,
          kevOnly,
          width: size.w,
          height: size.h,
          selectedGroupId,
        }),
      [dataset, domain, lens, kevTechIds, kevOnly, size.w, size.h, selectedGroupId]
    );

    // Wire D3 zoom & pan smoothly
    useEffect(() => {
      const svgEl = svgRef.current;
      const gEl = zoomGRef.current;
      if (!svgEl || !gEl) return;

      const svg = d3.select(svgEl);
      const g = d3.select(gEl);

      const zoom = d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.75, 4])
        .on('zoom', (event) => {
          g.attr(
            'transform',
            `translate(${geometry.cx},${geometry.cy}) ${event.transform.toString()}`
          );
        });

      g.attr('transform', `translate(${geometry.cx},${geometry.cy})`);
      svg.call(zoom).on('dblclick.zoom', null);
      zoomRef.current = zoom;

      return () => {
        svg.on('.zoom', null);
      };
    }, [geometry.cx, geometry.cy]);

    const resetView = () => {
      if (!svgRef.current || !zoomRef.current) return;
      d3.select(svgRef.current)
        .transition()
        .duration(200)
        .call(zoomRef.current.transform, d3.zoomIdentity);
    };

    const zoomBy = (factor: number) => {
      if (!svgRef.current || !zoomRef.current) return;
      d3.select(svgRef.current)
        .transition()
        .duration(180)
        .call(zoomRef.current.scaleBy, factor);
    };

    useImperativeHandle(ref, () => ({
      resetView,
      focusEntity: (target: SelectedEntityRef) => {
        let tacId: string | undefined;
        if (target.kind === 'tactic') {
          tacId = target.id;
        } else if (target.kind === 'technique') {
          const tech = dataset.techniques.find((t) => t.id === target.id);
          tacId = tech?.tacticIds.find((id) =>
            geometry.sectors.some((s) => s.tactic.id === id)
          );
        } else if (target.kind === 'group') {
          const grp = dataset.groups.find((g) => g.id === target.id);
          const firstTech = grp
            ? dataset.techniques.find((t) => grp.techniqueIds.includes(t.id))
            : undefined;
          tacId = firstTech?.tacticIds[0];
        } else if (target.kind === 'software') {
          const sw = dataset.software.find((s) => s.id === target.id);
          const firstTech = sw
            ? dataset.techniques.find((t) => sw.techniqueIds.includes(t.id))
            : undefined;
          tacId = firstTech?.tacticIds[0];
        }
        if (tacId) {
          setPulseTacticId(tacId);
          window.setTimeout(() => {
            setPulseTacticId((curr) => (curr === tacId ? null : curr));
          }, 1600);
        }
      },
    }));

    // Active highlight resolution for hover, keyboard focus, or pinned selection
    const activeRef = hovered ?? selected;

    const activeGroupNode = useMemo(() => {
      if (!activeRef || activeRef.kind !== 'group') return null;
      return geometry.groupNodes.find((gn) => gn.group.id === activeRef.id) ?? null;
    }, [activeRef, geometry.groupNodes]);

    // Build graceful bundled Bezier paths from the active threat group node to its
    // official (solid coral-rose) and inferred (dashed amber) technique bars.
    const activeThreatPaths = useMemo<{
      groupId: string;
      official: TracedEdge[];
      inferred: TracedEdge[];
    } | null>(() => {
      if (!activeGroupNode) return null;

      const sectorById = new Map(geometry.sectors.map((s) => [s.tactic.id, s]));
      // Deduplicate by parent technique so each technique receives one crisp glowing curve
      const primaryBarByTech = new Map<string, (typeof geometry.techniqueBars)[number]>();
      for (const bar of geometry.techniqueBars) {
        if (!primaryBarByTech.has(bar.technique.id)) {
          primaryBarByTech.set(bar.technique.id, bar);
        }
      }

      const makeEdge = (
        bar: (typeof geometry.techniqueBars)[number],
        reliability: 'official' | 'inferred',
        idx: number,
        via: string[]
      ): TracedEdge => {
        const sec = sectorById.get(bar.tacticId);
        // Pull quadratic control point subtly toward the tactic's inner node so edges fan cleanly
        const midX = (activeGroupNode.x + bar.anchorX) * 0.5;
        const midY = (activeGroupNode.y + bar.anchorY) * 0.5;
        const ctrlX = sec ? midX * 0.58 + sec.nodeX * 0.42 : midX * 0.85;
        const ctrlY = sec ? midY * 0.58 + sec.nodeY * 0.42 : midY * 0.85;
        const pathD = `M ${activeGroupNode.x.toFixed(1)},${activeGroupNode.y.toFixed(1)} Q ${ctrlX.toFixed(1)},${ctrlY.toFixed(1)} ${bar.anchorX.toFixed(1)},${bar.anchorY.toFixed(1)}`;
        return {
          key: `${activeGroupNode.group.id}:${reliability}:${bar.technique.id}`,
          techId: bar.technique.id,
          techName: bar.technique.name,
          tacticId: bar.tacticId,
          reliability,
          via,
          pathD,
          endX: bar.anchorX,
          endY: bar.anchorY,
          delayMs: Math.min(200, (idx % 14) * 14),
        };
      };

      const official: TracedEdge[] = [];
      let offIdx = 0;
      for (const tid of activeGroupNode.officialTechIds) {
        const bar = primaryBarByTech.get(tid);
        if (!bar) continue;
        official.push(makeEdge(bar, 'official', offIdx++, []));
      }

      const inferred: TracedEdge[] = [];
      let infIdx = 0;
      for (const tid of activeGroupNode.inferredTechIds) {
        const bar = primaryBarByTech.get(tid);
        if (!bar) continue;
        const via = activeGroupNode.inferredViaByTech.get(tid) ?? [];
        inferred.push(makeEdge(bar, 'inferred', infIdx++, via));
      }

      return { groupId: activeGroupNode.group.id, official, inferred };
    }, [activeGroupNode, geometry.sectors, geometry.techniqueBars]);

    const highlight = useMemo(() => {
      const litTactics = new Set<string>();
      const litTechs = new Set<string>();
      const officialTechs = new Set<string>();
      const inferredTechs = new Set<string>();
      const litLinks = new Set<string>();
      let centerCode = domain.toUpperCase();
      let centerSub = `${geometry.sectors.length} tactics`;
      let accentColor = '#ffb347';

      if (!activeRef) {
        if (externalHighlight && externalHighlight.techIds.size > 0) {
          centerCode = externalHighlight.label;
          centerSub = externalHighlight.subLabel;
          for (const tech of dataset.techniques) {
            if (externalHighlight.techIds.has(tech.id)) {
              litTechs.add(tech.parentId ?? tech.id);
              litTechs.add(tech.id);
              tech.tacticIds.forEach((tid) => litTactics.add(tid));
            }
          }
          for (const link of geometry.bundledLinks) {
            if (
              link.sharedTechniqueIds.some((tid) => litTechs.has(tid)) ||
              (litTactics.has(link.sourceTacticId) && litTactics.has(link.targetTacticId))
            ) {
              litLinks.add(link.id);
            }
          }
          return {
            isActive: true,
            isGroupActive: false,
            litTactics,
            litTechs,
            officialTechs,
            inferredTechs,
            litLinks,
            centerCode,
            centerSub,
            accentColor,
            isDashed: externalHighlight.dashed,
          };
        }
        return {
          isActive: false,
          isGroupActive: false,
          litTactics,
          litTechs,
          officialTechs,
          inferredTechs,
          litLinks,
          centerCode,
          centerSub,
          accentColor,
          isDashed: false,
        };
      }

      if (activeRef.kind === 'tactic') {
        const sec = geometry.sectors.find((s) => s.tactic.id === activeRef.id);
        litTactics.add(activeRef.id);
        centerCode = activeRef.id;
        centerSub = sec ? `${sec.tactic.parentTechniqueCount} tech` : 'Tactic';
        if (sec) accentColor = sec.color;
        for (const bar of geometry.techniqueBars) {
          if (bar.tacticId === activeRef.id) litTechs.add(bar.technique.id);
        }
        for (const link of geometry.bundledLinks) {
          if (link.sourceTacticId === activeRef.id || link.targetTacticId === activeRef.id) {
            litLinks.add(link.id);
            litTactics.add(link.sourceTacticId);
            litTactics.add(link.targetTacticId);
          }
        }
      } else if (activeRef.kind === 'technique') {
        const tech = dataset.techniques.find((t) => t.id === activeRef.id);
        const parentId = tech?.parentId ?? activeRef.id;
        litTechs.add(parentId);
        litTechs.add(activeRef.id);
        centerCode = activeRef.id;
        centerSub = tech ? `${tech.subTechniqueCount} sub` : 'Technique';
        const tIds = tech?.tacticIds ?? [];
        tIds.forEach((tid) => litTactics.add(tid));
        for (const link of geometry.bundledLinks) {
          if (
            link.sharedTechniqueIds.includes(parentId) ||
            (tIds.includes(link.sourceTacticId) && tIds.includes(link.targetTacticId))
          ) {
            litLinks.add(link.id);
          }
        }
      } else if (activeRef.kind === 'group') {
        const grp = dataset.groups.find((g) => g.id === activeRef.id);
        centerCode = activeRef.id;
        centerSub = grp?.name ?? 'Group';
        accentColor = '#f29494';
        if (activeGroupNode) {
          activeGroupNode.officialTechIds.forEach((tid) => {
            officialTechs.add(tid);
            litTechs.add(tid);
          });
          activeGroupNode.inferredTechIds.forEach((tid) => {
            inferredTechs.add(tid);
            litTechs.add(tid);
          });
          for (const bar of geometry.techniqueBars) {
            if (litTechs.has(bar.technique.id)) litTactics.add(bar.tacticId);
          }
        } else {
          const tSet = new Set(grp?.techniqueIds ?? []);
          for (const tech of dataset.techniques) {
            if (tSet.has(tech.id)) {
              const p = tech.parentId ?? tech.id;
              officialTechs.add(p);
              litTechs.add(p);
              tech.tacticIds.forEach((tid) => litTactics.add(tid));
            }
          }
        }
        for (const link of geometry.bundledLinks) {
          if (litTactics.has(link.sourceTacticId) && litTactics.has(link.targetTacticId)) {
            litLinks.add(link.id);
          }
        }
        return {
          isActive: true,
          isGroupActive: true,
          litTactics,
          litTechs,
          officialTechs,
          inferredTechs,
          litLinks,
          centerCode,
          centerSub,
          accentColor,
          isDashed: false,
        };
      } else if (activeRef.kind === 'software') {
        const sw = dataset.software.find((s) => s.id === activeRef.id);
        centerCode = activeRef.id;
        centerSub = sw?.name ?? 'Software';
        const tSet = new Set(sw?.techniqueIds ?? []);
        for (const tech of dataset.techniques) {
          if (tSet.has(tech.id)) {
            litTechs.add(tech.parentId ?? tech.id);
            tech.tacticIds.forEach((tid) => litTactics.add(tid));
          }
        }
        for (const link of geometry.bundledLinks) {
          if (litTactics.has(link.sourceTacticId) && litTactics.has(link.targetTacticId)) {
            litLinks.add(link.id);
          }
        }
      } else if (activeRef.kind === 'mitigation') {
        const mit = dataset.mitigations.find((m) => m.id === activeRef.id);
        centerCode = activeRef.id;
        centerSub = `${mit?.techniqueIds.length ?? 0} tech`;
        const tSet = new Set(mit?.techniqueIds ?? []);
        for (const tech of dataset.techniques) {
          if (tSet.has(tech.id)) {
            litTechs.add(tech.parentId ?? tech.id);
            tech.tacticIds.forEach((tid) => litTactics.add(tid));
          }
        }
      } else if (activeRef.kind === 'cve') {
        const v = dataset.vulnerabilities.find((x) => x.id === activeRef.id);
        centerCode = activeRef.id;
        centerSub = v?.kev ? 'CISA KEV' : 'CVE';
        const tSet = new Set(v?.techniqueIds ?? []);
        for (const tech of dataset.techniques) {
          if (tSet.has(tech.id)) {
            litTechs.add(tech.parentId ?? tech.id);
            tech.tacticIds.forEach((tid) => litTactics.add(tid));
          }
        }
      }

      return {
        isActive: true,
        isGroupActive: false,
        litTactics,
        litTechs,
        officialTechs,
        inferredTechs,
        litLinks,
        centerCode,
        centerSub,
        accentColor,
        isDashed: false,
      };
    }, [activeRef, activeGroupNode, dataset, domain, geometry, externalHighlight]);

    const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
      if (e.pointerType !== 'mouse') {
        setCursor(null);
        return;
      }
      const rect = e.currentTarget.getBoundingClientRect();
      setCursor({
        x: Math.round(e.clientX - rect.left - rect.width / 2),
        y: Math.round(e.clientY - rect.top - rect.height / 2),
      });
    };

    const filterBound = geometry.outerRingR + 60;

    return (
      <div
        ref={containerRef}
        className="relative h-full w-full touch-none select-none overflow-hidden"
        onPointerMove={handlePointerMove}
        onPointerLeave={() => setCursor(null)}
        onDoubleClick={resetView}
        onClick={() => onSelect(null)}
      >
        {/* Faint full-viewport drafting crosshair lines tracking cursor */}
        {cursor && (
          <div aria-hidden="true" className="pointer-events-none absolute inset-0 z-10 overflow-hidden">
            <div
              className="absolute inset-x-0 h-px"
              style={{
                top: size.h / 2 + cursor.y,
                backgroundColor: 'rgba(176, 190, 208, 0.34)',
              }}
            />
            <div
              className="absolute inset-y-0 w-px"
              style={{
                left: size.w / 2 + cursor.x,
                backgroundColor: 'rgba(176, 190, 208, 0.34)',
              }}
            />
            <div
              className="absolute px-2 py-0.5 font-mono text-[13px] font-medium tabular-nums"
              style={{
                left: Math.min(size.w - 148, Math.max(8, size.w / 2 + cursor.x + 10)),
                top: Math.min(size.h - 30, Math.max(8, size.h / 2 + cursor.y - 26)),
                backgroundColor: 'rgba(11, 15, 22, 0.90)',
                color: '#c3cfde',
              }}
            >
              x:{cursor.x} y:{-cursor.y}
            </div>
          </div>
        )}

        <svg
          ref={svgRef}
          width={size.w}
          height={size.h}
          viewBox={`0 0 ${size.w} ${size.h}`}
          className="block h-full w-full touch-none cursor-grab active:cursor-grabbing"
          role="img"
          aria-label={`CyberPent radial map for MITRE ATT&CK ${domain} showing ${geometry.sectors.length} tactics, technique bars scaled by sub-technique count, ${geometry.groupNodes.length} interactive threat group nodes, and bundled cross-tactic links.`}
        >
          <defs>
            {/* User-space glow filters prevent SVG clipping on horizontal/vertical curves */}
            <filter
              id="cp-glow-official"
              filterUnits="userSpaceOnUse"
              x={-filterBound}
              y={-filterBound}
              width={filterBound * 2}
              height={filterBound * 2}
            >
              <feGaussianBlur in="SourceGraphic" stdDeviation="3.2" result="blur" />
              <feColorMatrix
                in="blur"
                type="matrix"
                values="1 0 0 0 0.1  0 0.72 0 0 0  0 0 0.72 0 0  0 0 0 0.95 0"
                result="tinted"
              />
              <feMerge>
                <feMergeNode in="tinted" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>

            <filter
              id="cp-glow-inferred"
              filterUnits="userSpaceOnUse"
              x={-filterBound}
              y={-filterBound}
              width={filterBound * 2}
              height={filterBound * 2}
            >
              <feGaussianBlur in="SourceGraphic" stdDeviation="2.8" result="blur" />
              <feColorMatrix
                in="blur"
                type="matrix"
                values="1 0 0 0 0.1  0 0.85 0 0 0  0 0 0.45 0 0  0 0 0 0.95 0"
                result="tinted"
              />
              <feMerge>
                <feMergeNode in="tinted" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>

            <filter
              id="cp-glow-group-node"
              filterUnits="userSpaceOnUse"
              x={-filterBound}
              y={-filterBound}
              width={filterBound * 2}
              height={filterBound * 2}
            >
              <feGaussianBlur in="SourceGraphic" stdDeviation="4.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <g ref={zoomGRef} transform={`translate(${geometry.cx},${geometry.cy})`}>
            {/* Concentric precision guide rings */}
            <g className="pointer-events-none">
              <circle
                r={geometry.outerRingR + 1}
                fill="none"
                stroke="rgba(176, 190, 208, 0.42)"
                strokeWidth={1.25}
              />
              <circle
                r={geometry.barInnerMinR - 6}
                fill="none"
                stroke="rgba(176, 190, 208, 0.34)"
                strokeWidth={1.15}
                strokeDasharray="3 4"
              />
              <circle
                r={geometry.tacticNodeR}
                fill="none"
                stroke="rgba(176, 190, 208, 0.48)"
                strokeWidth={1.4}
              />
              {geometry.groupNodes.length > 0 && (
                <circle
                  r={geometry.groupRingR}
                  fill="none"
                  stroke={highlight.isGroupActive ? 'rgba(242, 148, 148, 0.42)' : 'rgba(224, 130, 130, 0.24)'}
                  strokeWidth={1.05}
                  strokeDasharray="2.5 4.5"
                  className="cp-transition"
                />
              )}
              <circle
                r={geometry.coreGuideR}
                fill="none"
                stroke="rgba(176, 190, 208, 0.28)"
                strokeWidth={1.0}
                strokeDasharray="2.5 4"
              />
              <line
                x1={-geometry.outerRingR - 14}
                x2={geometry.outerRingR + 14}
                y1={0}
                y2={0}
                stroke="rgba(176, 190, 208, 0.34)"
                strokeWidth={1.15}
              />
              <line
                x1={0}
                x2={0}
                y1={-geometry.outerRingR - 14}
                y2={geometry.outerRingR + 14}
                stroke="rgba(176, 190, 208, 0.34)"
                strokeWidth={1.15}
              />
            </g>

            {/* Layer 5 (innermost): Curved bundled links between tactics that share techniques */}
            <g className="layer-bundled-links pointer-events-none">
              {geometry.bundledLinks.map((link, idx) => {
                const isLit = !highlight.isActive || highlight.litLinks.has(link.id);
                const isAccent = highlight.isActive && !highlight.isGroupActive && highlight.litLinks.has(link.id);
                const strokeW = Math.min(3.6, 1.55 + link.weight * 0.36);
                const dur = link.lengthEstimate / (isAccent ? 66 : 36);
                const beginOffset = -((idx * 0.41) % dur);

                return (
                  <g key={link.id}>
                    <path
                      d={link.pathD}
                      fill="none"
                      stroke={isAccent ? highlight.accentColor : '#b4c2d4'}
                      strokeWidth={isAccent ? strokeW + 0.65 : strokeW}
                      strokeOpacity={
                        highlight.isGroupActive
                          ? 0.08
                          : isLit
                          ? isAccent
                            ? 0.96
                            : 0.62
                          : 0.08
                      }
                      strokeDasharray={isAccent && highlight.isDashed ? '5 3.5' : undefined}
                      className="cp-transition"
                    />
                    {particlesEnabled &&
                      !highlight.isGroupActive &&
                      (isAccent || (!highlight.isActive && idx < 24)) && (
                        <circle
                          r={isAccent ? 3.8 : 2.8}
                          fill={isAccent ? highlight.accentColor : '#f3f7fc'}
                          stroke="#0d121a"
                          strokeWidth={isAccent ? 1.15 : 0.95}
                          opacity={isAccent ? 1 : 0.92}
                        >
                          <animateMotion
                            dur={`${dur.toFixed(2)}s`}
                            begin={`${beginOffset.toFixed(2)}s`}
                            repeatCount="indefinite"
                            calcMode="linear"
                            path={link.pathD}
                          />
                        </circle>
                      )}
                  </g>
                );
              })}
            </g>

            {/* Interactive Traced Threat Paths: Official (solid coral-rose glow) & Inferred (dashed amber glow) */}
            {activeThreatPaths && (
              <g
                key={`threat-paths-${activeThreatPaths.groupId}`}
                className="layer-threat-group-paths pointer-events-none"
              >
                {/* Inferred edges (dashed amber glow, rendered beneath solid official lines so verified paths stay crisp on top) */}
                <g filter="url(#cp-glow-inferred)">
                  {activeThreatPaths.inferred.map((edge) => (
                    <g key={edge.key}>
                      <path
                        d={edge.pathD}
                        fill="none"
                        stroke="#ffb347"
                        strokeWidth={3.6}
                        strokeOpacity={0.22}
                        strokeDasharray="6 4"
                        strokeLinecap="round"
                        style={{ animationDelay: `${edge.delayMs}ms` }}
                        className="cp-threat-edge-inferred-glow"
                      />
                      <path
                        d={edge.pathD}
                        fill="none"
                        stroke="#ffc875"
                        strokeWidth={1.65}
                        strokeOpacity={0.92}
                        strokeDasharray="6 4"
                        strokeLinecap="round"
                        style={{ animationDelay: `${edge.delayMs}ms` }}
                        className="cp-threat-edge-inferred"
                      />
                      <circle
                        cx={edge.endX}
                        cy={edge.endY}
                        r={2.8}
                        fill="#0d121a"
                        stroke="#ffb347"
                        strokeWidth={1.4}
                        className="cp-threat-edge-inferred-glow"
                        style={{ animationDelay: `${edge.delayMs + 120}ms` }}
                      />
                    </g>
                  ))}
                </g>

                {/* Official edges (solid coral-rose glow with smooth pathLength stroke-dashoffset trace) */}
                <g filter="url(#cp-glow-official)">
                  {activeThreatPaths.official.map((edge) => (
                    <g key={edge.key}>
                      <path
                        d={edge.pathD}
                        pathLength={1}
                        fill="none"
                        stroke="#e87979"
                        strokeWidth={3.8}
                        strokeOpacity={0.26}
                        strokeLinecap="round"
                        style={{ animationDelay: `${edge.delayMs}ms` }}
                        className="cp-threat-edge-official-glow"
                      />
                      <path
                        d={edge.pathD}
                        pathLength={1}
                        fill="none"
                        stroke="#f7b0b0"
                        strokeWidth={1.65}
                        strokeOpacity={0.94}
                        strokeLinecap="round"
                        style={{ animationDelay: `${edge.delayMs}ms` }}
                        className="cp-threat-edge-official"
                      />
                      <circle
                        cx={edge.endX}
                        cy={edge.endY}
                        r={2.9}
                        fill="#f7b0b0"
                        stroke="#0d121a"
                        strokeWidth={1}
                        className="cp-threat-edge-inferred-glow"
                        style={{ animationDelay: `${edge.delayMs + 140}ms` }}
                      />
                    </g>
                  ))}
                </g>
              </g>
            )}

            {/* Layer 3: One radial bar per technique (length = sub-technique count) */}
            <g className="layer-technique-bars">
              {geometry.techniqueBars.map((bar) => {
                const isSelectedBar =
                  selected?.kind === 'technique' && selected.id === bar.technique.id;
                const isHoveredBar =
                  hovered?.kind === 'technique' && hovered.id === bar.technique.id;
                const isOfficialMatch =
                  highlight.isGroupActive && highlight.officialTechs.has(bar.technique.id);
                const isInferredMatch =
                  highlight.isGroupActive && highlight.inferredTechs.has(bar.technique.id);
                const isLit = highlight.isGroupActive
                  ? isOfficialMatch || isInferredMatch
                  : !highlight.isActive ||
                    highlight.litTechs.has(bar.technique.id) ||
                    highlight.litTactics.has(bar.tacticId);
                const isAccent =
                  isSelectedBar ||
                  isHoveredBar ||
                  isOfficialMatch ||
                  isInferredMatch ||
                  (highlight.isActive && highlight.litTechs.has(bar.technique.id));

                const fill = isOfficialMatch
                  ? '#f29494'
                  : isInferredMatch
                  ? '#ffb347'
                  : bar.hasKev && kevOnly
                  ? '#ffb347'
                  : bar.color;

                const statusNote = isOfficialMatch
                  ? ' · Official link'
                  : isInferredMatch
                  ? ' · Inferred via software'
                  : '';

                return (
                  <path
                    key={bar.key}
                    d={bar.arcPath}
                    fill={fill}
                    fillOpacity={isLit ? (isAccent ? 0.98 : bar.hasKev ? 0.82 : 0.62) : 0.12}
                    stroke={isInferredMatch ? '#ffe3b0' : isOfficialMatch ? '#ffe4e4' : undefined}
                    strokeWidth={isInferredMatch || isOfficialMatch ? 0.8 : undefined}
                    strokeDasharray={isInferredMatch ? '2 1.5' : undefined}
                    className="cp-transition cursor-pointer"
                    onMouseEnter={() =>
                      setHovered({ kind: 'technique', id: bar.technique.id })
                    }
                    onMouseLeave={() => setHovered(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect({ kind: 'technique', id: bar.technique.id });
                    }}
                  >
                    <title>
                      {`${bar.technique.id} ${bar.technique.name} (${bar.technique.subTechniqueCount} sub-techniques${bar.hasKev ? ' · KEV' : ''}${statusNote})`}
                    </title>
                  </path>
                );
              })}
            </g>

            {/* Layer 2: Segmented outer ring (one sector per tactic) */}
            <g className="layer-outer-sectors">
              {geometry.sectors.map((sec) => {
                const isSelectedTac =
                  selected?.kind === 'tactic' && selected.id === sec.tactic.id;
                const isHoveredTac =
                  hovered?.kind === 'tactic' && hovered.id === sec.tactic.id;
                const isLit = !highlight.isActive || highlight.litTactics.has(sec.tactic.id);
                const isAccent =
                  isSelectedTac ||
                  isHoveredTac ||
                  (highlight.isActive && highlight.litTactics.has(sec.tactic.id));

                return (
                  <path
                    key={`sec-${sec.tactic.id}`}
                    d={sec.arcPath}
                    fill={sec.color}
                    fillOpacity={
                      isSelectedTac || isHoveredTac
                        ? 1
                        : isLit
                        ? isAccent
                          ? 0.90
                          : 0.72
                        : 0.16
                    }
                    stroke="#0d121a"
                    strokeWidth={1.35}
                    className="cp-transition cursor-pointer focus:outline-none"
                    tabIndex={0}
                    role="button"
                    aria-label={`${sec.tactic.name} (${sec.tactic.id}), ${sec.tactic.parentTechniqueCount} techniques, ${sec.tactic.subTechniqueCount} sub-techniques`}
                    onMouseEnter={() => setHovered({ kind: 'tactic', id: sec.tactic.id })}
                    onMouseLeave={() => setHovered(null)}
                    onFocus={() => setHovered({ kind: 'tactic', id: sec.tactic.id })}
                    onBlur={() => setHovered(null)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelect({ kind: 'tactic', id: sec.tactic.id });
                      }
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect({ kind: 'tactic', id: sec.tactic.id });
                    }}
                  />
                );
              })}
            </g>

            {/* Layer 4: Inner tactic nodes */}
            <g className="layer-tactic-nodes">
              {geometry.sectors.map((sec) => {
                const isSelectedTac =
                  selected?.kind === 'tactic' && selected.id === sec.tactic.id;
                const isHoveredTac =
                  hovered?.kind === 'tactic' && hovered.id === sec.tactic.id;
                const isLit = !highlight.isActive || highlight.litTactics.has(sec.tactic.id);
                const isAccent =
                  isSelectedTac ||
                  isHoveredTac ||
                  (highlight.isActive && highlight.litTactics.has(sec.tactic.id));
                const showPulse = pulseTacticId === sec.tactic.id;

                return (
                  <g
                    key={`node-${sec.tactic.id}`}
                    transform={`translate(${sec.nodeX.toFixed(1)},${sec.nodeY.toFixed(1)})`}
                    className="cp-transition cursor-pointer focus:outline-none"
                    style={{ opacity: isLit ? 1 : 0.20 }}
                    onMouseEnter={() => setHovered({ kind: 'tactic', id: sec.tactic.id })}
                    onMouseLeave={() => setHovered(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect({ kind: 'tactic', id: sec.tactic.id });
                    }}
                  >
                    {showPulse && (
                      <circle
                        r={sec.nodeRadius + 4}
                        fill="none"
                        stroke={sec.color}
                        strokeWidth={2.1}
                        className="bp-pulse-ring"
                        pointerEvents="none"
                      />
                    )}
                    <circle
                      r={sec.nodeRadius}
                      fill={isSelectedTac || isHoveredTac ? sec.color : '#0d121a'}
                      stroke={sec.color}
                      strokeOpacity={isAccent ? 1 : 0.95}
                      strokeWidth={isSelectedTac || isHoveredTac ? 2.6 : 2.1}
                    />
                  </g>
                );
              })}
            </g>

            {/* Threat Group Nodes on the inner ring (hover/focus traces glowing Official & Inferred paths) */}
            {geometry.groupNodes.length > 0 && (
              <g className="layer-threat-group-nodes">
                {geometry.groupNodes.map((gn) => {
                  const isSelectedGrp =
                    selected?.kind === 'group' && selected.id === gn.group.id;
                  const isHoveredGrp =
                    hovered?.kind === 'group' && hovered.id === gn.group.id;
                  const isActiveGrp = isSelectedGrp || isHoveredGrp;
                  const dimForOther = highlight.isActive && !isActiveGrp;
                  const showLabel =
                    !geometry.isPhone && (lens === 'groups' || isActiveGrp);

                  return (
                    <g
                      key={`grp-${gn.group.id}`}
                      transform={`translate(${gn.x.toFixed(1)},${gn.y.toFixed(1)})`}
                      className="cp-group-node-ring cursor-pointer focus:outline-none"
                      style={{
                        opacity: dimForOther ? 0.24 : 1,
                        filter: isActiveGrp ? 'url(#cp-glow-group-node)' : undefined,
                      }}
                      tabIndex={0}
                      role="button"
                      aria-label={`Threat group ${gn.group.name} (${gn.group.id}): ${gn.officialCount} official technique links, ${gn.inferredCount} inferred via software. Hover or focus to trace threat paths.`}
                      onMouseEnter={() => setHovered({ kind: 'group', id: gn.group.id })}
                      onMouseLeave={() => setHovered(null)}
                      onFocus={() => setHovered({ kind: 'group', id: gn.group.id })}
                      onBlur={() => setHovered(null)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onSelect({ kind: 'group', id: gn.group.id });
                        }
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelect({ kind: 'group', id: gn.group.id });
                      }}
                    >
                      <title>
                        {`${gn.group.name} (${gn.group.id}) · ${gn.officialCount} official (solid) · ${gn.inferredCount} inferred via software (dashed)`}
                      </title>
                      {/* Generous invisible hit ring for easy pointer/touch targeting */}
                      <circle r={Math.max(14, gn.radius + 7)} fill="transparent" />
                      {isActiveGrp && (
                        <circle
                          r={gn.radius + 4.5}
                          fill="rgba(242, 148, 148, 0.16)"
                          stroke="#f7b0b0"
                          strokeWidth={1.2}
                          className="cp-transition"
                        />
                      )}
                      <circle
                        r={isActiveGrp ? gn.radius + 1.6 : gn.radius}
                        fill={isActiveGrp ? '#f29494' : '#24181c'}
                        stroke={isActiveGrp ? '#ffe4e4' : '#e08282'}
                        strokeWidth={isActiveGrp ? 2.2 : 1.7}
                        className="cp-transition"
                      />
                      {/* Tiny center diamond cue distinguishes threat group nodes from circular tactic nodes */}
                      <rect
                        x={-2}
                        y={-2}
                        width={4}
                        height={4}
                        transform="rotate(45)"
                        fill={isActiveGrp ? '#0d121a' : '#f29494'}
                        pointerEvents="none"
                      />
                      {showLabel && (
                        <text
                          x={gn.labelX - gn.x}
                          y={gn.labelY - gn.y}
                          textAnchor={gn.labelAnchor}
                          fontFamily="var(--font-mono)"
                          fontSize={isActiveGrp ? 11.5 : 10.5}
                          fontWeight={isActiveGrp ? 700 : 500}
                          fill={isActiveGrp ? '#ffe8e8' : '#e2b4b4'}
                          pointerEvents="none"
                        >
                          {gn.shortLabel}
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            )}

            {/* Layer 1 (outermost): Dashed leader lines + tactic callouts (polar IDs on phone, name+meta on tablet/desktop) */}
            <g className="layer-tactic-callouts">
              {geometry.sectors.map((sec) => {
                const isSelectedTac =
                  selected?.kind === 'tactic' && selected.id === sec.tactic.id;
                const isHoveredTac =
                  hovered?.kind === 'tactic' && hovered.id === sec.tactic.id;
                const isLit = !highlight.isActive || highlight.litTactics.has(sec.tactic.id);
                const isAccent =
                  isSelectedTac ||
                  isHoveredTac ||
                  (highlight.isActive && highlight.litTactics.has(sec.tactic.id));
                const anchor = sec.labelAnchor;
                const hasKevAccent = geometry.isPhone && sec.kevCount > 0 && kevOnly;

                return (
                  <g
                    key={`lbl-${sec.tactic.id}`}
                    className="cp-transition cursor-pointer"
                    style={{ opacity: isLit ? 1 : 0.22 }}
                    onMouseEnter={() => setHovered({ kind: 'tactic', id: sec.tactic.id })}
                    onMouseLeave={() => setHovered(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect({ kind: 'tactic', id: sec.tactic.id });
                    }}
                  >
                    <path
                      d={sec.leaderPath}
                      fill="none"
                      stroke={hasKevAccent ? '#ffb347' : sec.color}
                      strokeOpacity={isAccent || hasKevAccent ? 1 : 0.72}
                      strokeWidth={isAccent ? 2.0 : 1.45}
                      strokeDasharray={geometry.isPhone ? '2.5 2.5' : '3.5 3.5'}
                    />
                    <circle
                      cx={sec.anchorX}
                      cy={sec.anchorY}
                      r={isAccent ? 3.5 : 2.8}
                      fill={hasKevAccent ? '#ffb347' : sec.color}
                    />
                    {geometry.isPhone ? (
                      <>
                        {/* Expanded transparent touch target around compact phone ID label */}
                        <rect
                          x={
                            anchor === 'middle'
                              ? sec.labelX - 29
                              : anchor === 'start'
                              ? sec.labelX - 6
                              : sec.labelX - 52
                          }
                          y={sec.labelY - 14}
                          width={58}
                          height={24}
                          fill="transparent"
                        />
                        <text
                          x={sec.labelX}
                          y={sec.labelY}
                          textAnchor={anchor}
                          fontFamily="var(--font-mono)"
                          fontSize={12}
                          fontWeight={isAccent ? 700 : 600}
                          fill={hasKevAccent ? '#ffb347' : sec.color}
                        >
                          {sec.displayName}
                        </text>
                      </>
                    ) : (
                      <>
                        <text
                          x={sec.labelX}
                          y={sec.labelY - 3}
                          textAnchor={anchor}
                          fontFamily="var(--font-sans)"
                          fontSize={geometry.isCompact ? 13.5 : 14.5}
                          fontWeight={isAccent ? 700 : 600}
                          fill="#f1f5fb"
                        >
                          {sec.displayName}
                        </text>
                        <text
                          x={sec.labelX}
                          y={sec.labelY + 14}
                          textAnchor={anchor}
                          fontFamily="var(--font-mono)"
                          fontSize={geometry.isCompact ? 12.5 : 13}
                          fontWeight={500}
                          fill={hasKevAccent ? '#ffb347' : sec.color}
                        >
                          {sec.metaText}
                        </text>
                      </>
                    )}
                  </g>
                );
              })}
            </g>

            {/* Center Reticle Readout */}
            <g className="pointer-events-none">
              <circle
                r={geometry.reticleR}
                fill="rgba(13, 18, 26, 0.94)"
                stroke={highlight.isActive ? highlight.accentColor : 'rgba(176, 190, 208, 0.54)'}
                strokeWidth={highlight.isActive ? 1.8 : 1.4}
                className="cp-transition"
              />
              <text
                y={-3}
                textAnchor="middle"
                fontFamily="var(--font-mono)"
                fontSize={geometry.isPhone ? (geometry.outerRingR < 105 ? 9.5 : 11.5) : 14}
                fontWeight={700}
                fill={highlight.isActive ? highlight.accentColor : '#f1f5fb'}
              >
                {highlight.centerCode.length > 10
                  ? `${highlight.centerCode.slice(0, 9)}…`
                  : highlight.centerCode}
              </text>
              <text
                y={geometry.isPhone ? 11 : 16}
                textAnchor="middle"
                fontFamily="var(--font-mono)"
                fontSize={geometry.isPhone ? (geometry.outerRingR < 105 ? 9 : 10.5) : 13}
                fontWeight={500}
                fill="#c3cfde"
              >
                {highlight.centerSub.length > 10
                  ? `${highlight.centerSub.slice(0, 9)}…`
                  : highlight.centerSub}
              </text>
            </g>
          </g>
        </svg>

        {/* Compact Top-Left Threat Path Readout (only shown while hovering/selecting a threat group node) */}
        {activeGroupNode && (
          <div
            role="status"
            aria-live="polite"
            className="pointer-events-none absolute top-3 left-4 z-20 max-w-[calc(100vw-9rem)] border px-3 py-2 font-mono text-[12px] sm:left-6 lg:left-8"
            style={{
              backgroundColor: 'rgba(13, 18, 26, 0.95)',
              borderColor: 'rgba(242, 148, 148, 0.52)',
              color: 'var(--bp-ink)',
            }}
          >
            <div className="flex items-baseline gap-2">
              <span className="font-semibold" style={{ color: '#f7b0b0' }}>
                {activeGroupNode.group.name}
              </span>
              <span className="text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                {activeGroupNode.group.id}
              </span>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px]">
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block w-4 border-t-2 border-solid"
                  style={{ borderColor: '#f7b0b0' }}
                  aria-hidden="true"
                />
                <span>
                  <strong>{activeGroupNode.officialCount}</strong> Official
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block w-4 border-t-2 border-dashed"
                  style={{ borderColor: '#ffb347' }}
                  aria-hidden="true"
                />
                <span>
                  <strong>{activeGroupNode.inferredCount}</strong> Inferred{' '}
                  <span style={{ color: 'var(--bp-muted)' }}>(via software)</span>
                </span>
              </span>
            </div>
          </div>
        )}

        {/* Top-right Zoom & Reset Controls (44px touch targets) */}
        <div
          className="absolute top-3 right-4 z-20 flex items-center gap-1.5 sm:right-6 lg:right-8"
          style={{ right: 'max(1rem, env(safe-area-inset-right, 0px))' }}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            onClick={() => zoomBy(1.25)}
            aria-label="Zoom in"
            title="Zoom in"
            className="cp-transition flex h-11 w-11 items-center justify-center border hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
            style={{
              backgroundColor: 'rgba(13, 18, 26, 0.9)',
              borderColor: 'var(--bp-line)',
              color: 'var(--bp-muted)',
            }}
          >
            <Plus className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => zoomBy(0.8)}
            aria-label="Zoom out"
            title="Zoom out"
            className="cp-transition flex h-11 w-11 items-center justify-center border hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
            style={{
              backgroundColor: 'rgba(13, 18, 26, 0.9)',
              borderColor: 'var(--bp-line)',
              color: 'var(--bp-muted)',
            }}
          >
            <Minus className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={resetView}
            aria-label="Reset zoom"
            title="Reset zoom"
            className="cp-transition flex h-11 w-11 items-center justify-center border hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
            style={{
              backgroundColor: 'rgba(13, 18, 26, 0.9)',
              borderColor: 'var(--bp-line)',
              color: 'var(--bp-muted)',
            }}
          >
            <RotateCcw className="h-4 w-4" />
          </button>
        </div>

        {/* Phone-only compact gesture hint & reliability legend */}
        {geometry.isPhone && (
          <div
            className="pointer-events-none absolute inset-x-4 bottom-2 z-20 flex items-center justify-between gap-2 font-mono text-[11.5px] font-medium"
            style={{ color: '#b8c5d6' }}
          >
            <span>Tap tactic or group · Pinch zoom</span>
            <span className="inline-flex items-center gap-2.5">
              <span className="inline-flex items-center gap-1">
                <span className="inline-block w-3.5 border-t-2 border-solid" style={{ borderColor: '#f7b0b0' }} />
                Official
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="inline-block w-3.5 border-t-2 border-dashed" style={{ borderColor: '#ffb347' }} />
                Inferred
              </span>
            </span>
          </div>
        )}
      </div>
    );
  }
);
