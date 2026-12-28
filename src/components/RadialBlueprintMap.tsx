import * as d3 from 'd3';
import { Minus, Plus, RotateCcw } from 'lucide-react';
import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react';
import type {
  AttackMapDataset,
  EntityKind,
  MapDomain,
  MapLens,
  SelectedEntityRef,
} from '../types/attackMap.ts';

export interface RadialBlueprintHandle {
  resetView: () => void;
  focusNode: (ref: SelectedEntityRef) => void;
}

interface RadialBlueprintMapProps {
  dataset: AttackMapDataset;
  domain: MapDomain;
  lens: MapLens;
  selected: SelectedEntityRef | null;
  particlesEnabled?: boolean;
  onSelect: (ref: SelectedEntityRef | null) => void;
}

interface TacticSector {
  id: string;
  name: string;
  shortName: string;
  startAngle: number;
  endAngle: number;
  midAngle: number;
  count: number;
  displayCount: number;
  labelSide: 'left' | 'right';
  labelX: number;
  labelY: number;
  elbowX: number;
  elbowY: number;
  anchorX: number;
  anchorY: number;
}

interface HistBar {
  id: string;
  tacticId: string;
  startAngle: number;
  endAngle: number;
  innerR: number;
  outerR: number;
  techId?: string;
}

interface BranchPoint {
  id: string;
  kind: EntityKind;
  tacticId: string;
  parentId?: string;
  label: string;
  angle: number;
  radius: number;
  x: number;
  y: number;
}

interface InnerPackedNode {
  id: string;
  kind: EntityKind;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  r: number;
  tacticIds: string[];
  degree: number;
  isParent?: boolean;
}

interface ChordEdge {
  id: string;
  fromX: number;
  fromY: number;
  toX: number;
  toY: number;
  sourceKey: string;
  targetKey: string;
}

const R_OUTER = 296;
const R_HIST_BASE = 293;
const R_HIST_INNER_FLOOR = 240;
const R_BRANCH_RING = 234;
const R_PARENT_RING = 200;
const R_SUB_RING = 172;
const R_PACK_OUTER = 152;
const R_CORE_CLEAR = 36;

const COLORS = {
  bg: '#080C12',
  ink: '#E8EEF5',
  muted: '#94A3B8',
  line: '#283446',
  lineSoft: '#1A2331',
  lineBar: '#3B4C63',
  accent: '#E5A93B',
  accentSoftNode: 'rgba(229, 169, 59, 0.22)',
  group: '#D67B7B',
  software: '#7BB3D4',
  mitigation: '#72B89A',
  nodeFill: '#121A26',
  nodeFillBright: '#1B2535',
};

function keyOf(kind: EntityKind, id: string): string {
  return `${kind}:${id}`;
}

/**
 * Polar angle in D3 radial convention (0 at 12 o'clock, clockwise) -> SVG Cartesian (x, y)
 */
function polarToXY(angle: number, radius: number): [number, number] {
  return [Math.sin(angle) * radius, -Math.cos(angle) * radius];
}

function relaxLabels(items: Array<{ id: string; rawY: number; minGap: number }>): Map<string, number> {
  const sorted = [...items].sort((a, b) => a.rawY - b.rawY);
  const ys = sorted.map((it) => it.rawY);
  const gap = sorted[0]?.minGap ?? 34;

  // Forward pass
  for (let i = 1; i < ys.length; i++) {
    if (ys[i] - ys[i - 1] < gap) {
      ys[i] = ys[i - 1] + gap;
    }
  }
  // Backward centering pass
  const maxAllowed = 366;
  const minAllowed = -366;
  if (ys.length > 0 && ys[ys.length - 1] > maxAllowed) {
    const shift = ys[ys.length - 1] - maxAllowed;
    for (let i = 0; i < ys.length; i++) ys[i] -= shift;
  }
  for (let i = ys.length - 2; i >= 0; i--) {
    if (ys[i + 1] - ys[i] < gap) {
      ys[i] = ys[i + 1] - gap;
    }
  }
  if (ys.length > 0 && ys[0] < minAllowed) {
    const shift = minAllowed - ys[0];
    for (let i = 0; i < ys.length; i++) ys[i] += shift;
  }

  const out = new Map<string, number>();
  sorted.forEach((it, idx) => out.set(it.id, ys[idx]));
  return out;
}

export const RadialBlueprintMap = forwardRef<RadialBlueprintHandle, RadialBlueprintMapProps>(
  function RadialBlueprintMap({ dataset, domain, lens, selected, particlesEnabled = true, onSelect }, ref) {
    const svgRef = useRef<SVGSVGElement | null>(null);
    const zoomGRef = useRef<SVGGElement | null>(null);
    const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
    const [hovered, setHovered] = useState<SelectedEntityRef | null>(null);
    const [pulseKey, setPulseKey] = useState<string | null>(null);

    // Filter domain slice
    const domainData = useMemo(() => {
      const tactics = [...dataset.tactics]
        .filter((t) => t.domain === domain)
        .sort((a, b) => a.order - b.order);
      const tacticIds = new Set(tactics.map((t) => t.id));

      const techniques = dataset.techniques.filter(
        (t) => t.domains.includes(domain) || t.tacticIds.some((tid) => tacticIds.has(tid))
      );
      const techIds = new Set(techniques.map((t) => t.id));

      const groups = dataset.groups.filter(
        (g) => g.domains.includes(domain) || g.techniqueIds.some((tid) => techIds.has(tid))
      );
      const software = dataset.software.filter(
        (s) => s.domains.includes(domain) || s.techniqueIds.some((tid) => techIds.has(tid))
      );

      return { tactics, techniques, groups, software, tacticIds, techIds };
    }, [dataset, domain]);

    // Build complete radial geometry declaratively (pure math + D3 pack/arc/linkRadial)
    const geometry = useMemo(() => {
      const { tactics, techniques, groups, software } = domainData;
      const numTactics = Math.max(1, tactics.length);
      const gapAngle = numTactics > 10 ? 0.022 : 0.032;
      const sectorSpan = (Math.PI * 2) / numTactics;

      // Count mapped items per tactic for histogram & callouts
      const techsByTactic = new Map<string, typeof techniques>();
      tactics.forEach((tac) => techsByTactic.set(tac.id, []));
      techniques.forEach((t) => {
        t.tacticIds.forEach((tid) => {
          if (techsByTactic.has(tid)) {
            techsByTactic.get(tid)!.push(t);
          }
        });
      });

      const maxTechCount = Math.max(
        1,
        ...tactics.map((tac) => tac.totalCatalogCount ?? techsByTactic.get(tac.id)?.length ?? 0)
      );

      const leftRaw: Array<{ id: string; rawY: number; minGap: number }> = [];
      const rightRaw: Array<{ id: string; rawY: number; minGap: number }> = [];

      const rawSectors: TacticSector[] = tactics.map((tac, idx) => {
        const startAngle = idx * sectorSpan + gapAngle / 2;
        const endAngle = (idx + 1) * sectorSpan - gapAngle / 2;
        const midAngle = (startAngle + endAngle) / 2;
        const [ax, ay] = polarToXY(midAngle, R_OUTER + 4);
        const [ex, ey] = polarToXY(midAngle, R_OUTER + 28);
        const isRight = Math.sin(midAngle) >= 0;
        const count = techsByTactic.get(tac.id)?.length ?? 0;
        const displayCount = tac.totalCatalogCount ?? count;

        (isRight ? rightRaw : leftRaw).push({ id: tac.id, rawY: ey, minGap: 42 });

        return {
          id: tac.id,
          name: tac.name,
          shortName: tac.shortName,
          startAngle,
          endAngle,
          midAngle,
          count,
          displayCount,
          labelSide: isRight ? 'right' : 'left',
          labelX: isRight ? 364 : -364,
          labelY: ey,
          elbowX: ex,
          elbowY: ey,
          anchorX: ax,
          anchorY: ay,
        };
      });

      const leftY = relaxLabels(leftRaw);
      const rightY = relaxLabels(rightRaw);

      const sectors = rawSectors.map((s) => {
        const finalY = (s.labelSide === 'right' ? rightY.get(s.id) : leftY.get(s.id)) ?? s.labelY;
        const [ex, ey] = polarToXY(s.midAngle, R_OUTER + 24);
        return { ...s, labelY: finalY, elbowX: ex, elbowY: ey };
      });

      // Layer 2: Outer Circular Histogram bars (inward from outer ring)
      const histBars: HistBar[] = [];
      sectors.forEach((sec) => {
        const secTechs = techsByTactic.get(sec.id) ?? [];
        const barCount = Math.max(3, secTechs.length);
        const usableSpan = sec.endAngle - sec.startAngle;
        const slot = usableSpan / barCount;
        const barPad = slot * 0.16;

        // Tactic baseline density modulated smoothly by catalog count + individual technique weight
        const sectorRatio = sec.displayCount / maxTechCount;
        for (let i = 0; i < barCount; i++) {
          const tech = secTechs[i];
          const bStart = sec.startAngle + i * slot + barPad;
          const bEnd = sec.startAngle + (i + 1) * slot - barPad;
          const weight = tech
            ? tech.parentId
              ? 0.56
              : 0.78 + (tech.mitigationIds.length % 3) * 0.08
            : 0.35 + ((i * 3) % 4) * 0.1;
          const depth = Math.max(
            12,
            (R_HIST_BASE - R_HIST_INNER_FLOOR) * (0.28 + 0.72 * sectorRatio) * Math.min(1, weight)
          );
          histBars.push({
            id: `${sec.id}-bar-${i}`,
            tacticId: sec.id,
            startAngle: bStart,
            endAngle: Math.max(bStart + 0.004, bEnd),
            innerR: R_HIST_BASE - depth,
            outerR: R_HIST_BASE,
            techId: tech?.id,
          });
        }
      });

      // Layer 3: Curved Branching Lines (Tactic -> Parent Technique -> Sub-technique)
      const branchPoints: BranchPoint[] = [];
      const branchLinks: Array<{ id: string; source: [number, number]; target: [number, number]; tacticId: string; techId: string }> = [];
      const techBranchCoord = new Map<string, BranchPoint>();

      sectors.forEach((sec) => {
        const secTechs = techsByTactic.get(sec.id) ?? [];
        const parents = secTechs.filter((t) => !t.parentId);
        const subs = secTechs.filter((t) => Boolean(t.parentId));
        const [tx, ty] = polarToXY(sec.midAngle, R_BRANCH_RING);
        const secSpan = sec.endAngle - sec.startAngle;

        parents.forEach((p, pi) => {
          const pAngle = sec.startAngle + ((pi + 0.5) / Math.max(1, parents.length)) * secSpan;
          const [px, py] = polarToXY(pAngle, R_PARENT_RING);
          const pt: BranchPoint = {
            id: p.id,
            kind: 'technique',
            tacticId: sec.id,
            label: p.name,
            angle: pAngle,
            radius: R_PARENT_RING,
            x: px,
            y: py,
          };
          branchPoints.push(pt);
          if (!techBranchCoord.has(p.id)) techBranchCoord.set(p.id, pt);

          branchLinks.push({
            id: `br-${sec.id}-${p.id}`,
            source: [sec.midAngle, R_BRANCH_RING],
            target: [pAngle, R_PARENT_RING],
            tacticId: sec.id,
            techId: p.id,
          });

          const childSubs = subs.filter((s) => s.parentId === p.id);
          childSubs.forEach((sub, si) => {
            const subOffset =
              childSubs.length === 1
                ? 0
                : ((si / (childSubs.length - 1)) - 0.5) * Math.min(0.11, secSpan * 0.55);
            const sAngle = pAngle + subOffset;
            const [sx, sy] = polarToXY(sAngle, R_SUB_RING);
            const spt: BranchPoint = {
              id: sub.id,
              kind: 'technique',
              tacticId: sec.id,
              parentId: p.id,
              label: sub.name,
              angle: sAngle,
              radius: R_SUB_RING,
              x: sx,
              y: sy,
            };
            branchPoints.push(spt);
            if (!techBranchCoord.has(sub.id)) techBranchCoord.set(sub.id, spt);

            branchLinks.push({
              id: `sub-${sec.id}-${sub.id}`,
              source: [pAngle, R_PARENT_RING],
              target: [sAngle, R_SUB_RING],
              tacticId: sec.id,
              techId: sub.id,
            });
          });
        });

        // Orphan sub-techniques whose parent isn't in this tactic
        const orphanSubs = subs.filter((s) => !parents.some((p) => p.id === s.parentId));
        orphanSubs.forEach((sub, oi) => {
          const sAngle = sec.startAngle + ((oi + 0.5) / Math.max(1, orphanSubs.length)) * secSpan;
          const [sx, sy] = polarToXY(sAngle, R_SUB_RING);
          const spt: BranchPoint = {
            id: sub.id,
            kind: 'technique',
            tacticId: sec.id,
            parentId: sub.parentId,
            label: sub.name,
            angle: sAngle,
            radius: R_SUB_RING,
            x: sx,
            y: sy,
          };
          branchPoints.push(spt);
          if (!techBranchCoord.has(sub.id)) techBranchCoord.set(sub.id, spt);
          branchLinks.push({
            id: `orph-${sec.id}-${sub.id}`,
            source: [tx === 0 && ty === 0 ? sec.midAngle : sec.midAngle, R_BRANCH_RING],
            target: [sAngle, R_SUB_RING],
            tacticId: sec.id,
            techId: sub.id,
          });
        });
      });

      // Layer 4: Packed Inner Nodes via d3.pack()
      const techById = new Map(dataset.techniques.map((t) => [t.id, t]));
      type PackDatum = {
        name: string;
        value?: number;
        id?: string;
        kind?: EntityKind;
        label?: string;
        sublabel?: string;
        tacticIds?: string[];
        degree?: number;
        isParent?: boolean;
        children?: PackDatum[];
      };

      let packChildren: PackDatum[] = [];

      if (lens === 'techniques') {
        // Group techniques by primary tactic cluster for structured, concentric packing
        const byTactic = new Map<string, PackDatum[]>();
        tactics.forEach((tac) => byTactic.set(tac.id, []));

        techniques.forEach((t) => {
          const groupCount = groups.filter((g) => g.techniqueIds.includes(t.id)).length;
          const cveCount = dataset.vulnerabilities.filter((v) => v.techniqueIds.includes(t.id)).length;
          const deg = Math.max(1, groupCount + cveCount + t.mitigationIds.length);
          const item: PackDatum = {
            name: t.id,
            id: t.id,
            kind: 'technique',
            label: t.name,
            sublabel: t.id,
            tacticIds: t.tacticIds,
            degree: deg,
            isParent: !t.parentId,
            value: (t.parentId ? 1.2 : 2.1) + deg * 0.48,
          };
          const primaryTac = t.tacticIds.find((tid) => byTactic.has(tid)) ?? tactics[0]?.id;
          if (primaryTac) byTactic.get(primaryTac)!.push(item);
        });

        packChildren = tactics
          .map((tac) => ({
            name: tac.id,
            children: byTactic.get(tac.id) ?? [],
          }))
          .filter((c) => c.children.length > 0);
      } else if (lens === 'groups') {
        packChildren = groups.map((g) => {
          const tacs = new Set<string>();
          g.techniqueIds.forEach((tid) => techById.get(tid)?.tacticIds.forEach((x) => tacs.add(x)));
          const deg = g.techniqueIds.length + g.softwareIds.length;
          return {
            name: g.id,
            id: g.id,
            kind: 'group' as EntityKind,
            label: g.name,
            sublabel: g.id,
            tacticIds: Array.from(tacs),
            degree: deg,
            isParent: true,
            value: Math.max(3, deg * 1.4),
          };
        });
      } else {
        packChildren = software.map((s) => {
          const tacs = new Set<string>();
          s.techniqueIds.forEach((tid) => techById.get(tid)?.tacticIds.forEach((x) => tacs.add(x)));
          const deg = s.techniqueIds.length + s.groupIds.length;
          return {
            name: s.id,
            id: s.id,
            kind: 'software' as EntityKind,
            label: s.name,
            sublabel: s.id,
            tacticIds: Array.from(tacs),
            degree: deg,
            isParent: s.kind === 'tool',
            value: Math.max(3, deg * 1.3),
          };
        });
      }

      const root = d3
        .hierarchy<PackDatum>({ name: 'root', children: packChildren })
        .sum((d) => d.value ?? 0)
        .sort((a, b) => (b.value ?? 0) - (a.value ?? 0));

      const packLayout = d3
        .pack<PackDatum>()
        .size([R_PACK_OUTER * 2, R_PACK_OUTER * 2])
        .padding(lens === 'techniques' ? 4.2 : 8.5);

      const packed = packLayout(root);
      const rawInnerNodes: InnerPackedNode[] = [];

      packed.leaves().forEach((leaf) => {
        const d = leaf.data;
        if (!d.id || !d.kind) return;
        let x = leaf.x - R_PACK_OUTER;
        let y = leaf.y - R_PACK_OUTER;
        const dist = Math.hypot(x, y);
        const minCenterDist = R_CORE_CLEAR + Math.min(leaf.r, 20);
        // Push nodes gently out of the center '+' crosshair HUD zone so ID/name readout is crystal clear
        if (dist < minCenterDist) {
          const angle = dist > 0.01 ? Math.atan2(y, x) : rawInnerNodes.length * 1.1;
          x = Math.cos(angle) * minCenterDist;
          y = Math.sin(angle) * minCenterDist;
        }
        // Keep safely inside the packing ring
        const maxDist = R_PACK_OUTER - Math.min(leaf.r * 0.72, 16);
        const newDist = Math.hypot(x, y);
        if (newDist > maxDist && newDist > 0) {
          x = (x / newDist) * maxDist;
          y = (y / newDist) * maxDist;
        }

        rawInnerNodes.push({
          id: d.id,
          kind: d.kind,
          label: d.label ?? d.id,
          sublabel: d.sublabel ?? d.id,
          x,
          y,
          r: Math.max(4.5, Math.min(leaf.r * 0.88, lens === 'techniques' ? 14.5 : 27)),
          tacticIds: d.tacticIds ?? [],
          degree: d.degree ?? 1,
          isParent: d.isParent,
        });
      });

      // Gentle circle-separation passes so nodes shifted around center reticle never overlap
      for (let iter = 0; iter < 18; iter++) {
        for (let i = 0; i < rawInnerNodes.length; i++) {
          for (let j = i + 1; j < rawInnerNodes.length; j++) {
            const a = rawInnerNodes[i];
            const b = rawInnerNodes[j];
            const dx = b.x - a.x;
            const dy = b.y - a.y;
            const dist = Math.hypot(dx, dy) || 0.001;
            const minDist = a.r + b.r + 3.2;
            if (dist < minDist) {
              const push = (minDist - dist) * 0.5;
              const nx = dx / dist;
              const ny = dy / dist;
              a.x -= nx * push;
              a.y -= ny * push;
              b.x += nx * push;
              b.y += ny * push;
            }
          }
          // Re-enforce core clearance and outer ring bounds
          const n = rawInnerNodes[i];
          const dCenter = Math.hypot(n.x, n.y) || 0.001;
          const minCore = R_CORE_CLEAR + n.r + 5;
          const maxOuter = R_PACK_OUTER - n.r - 3;
          if (dCenter < minCore) {
            n.x = (n.x / dCenter) * minCore;
            n.y = (n.y / dCenter) * minCore;
          } else if (dCenter > maxOuter && maxOuter > minCore) {
            n.x = (n.x / dCenter) * maxOuter;
            n.y = (n.y / dCenter) * maxOuter;
          }
        }
      }

      const innerMap = new Map(rawInnerNodes.map((n) => [keyOf(n.kind, n.id), n]));
      const sectorMap = new Map(sectors.map((s) => [s.id, s]));

      return {
        sectors,
        sectorMap,
        histBars,
        branchPoints,
        branchLinks,
        techBranchCoord,
        innerNodes: rawInnerNodes,
        innerMap,
      };
    }, [dataset, domainData, lens]);

    // Compute active neighborhood & curved interior chords for hovered or selected item
    const activeRef = hovered ?? selected;

    const highlight = useMemo(() => {
      const litKeys = new Set<string>();
      const litTactics = new Set<string>();
      const litTechs = new Set<string>();
      const chords: ChordEdge[] = [];

      if (!activeRef) {
        return { isActive: false, litKeys, litTactics, litTechs, chords, centerId: '', centerLabel: '' };
      }

      const aKey = keyOf(activeRef.kind, activeRef.id);
      litKeys.add(aKey);

      let centerId = activeRef.id;
      let centerLabel = activeRef.id;

      const techById = new Map(dataset.techniques.map((t) => [t.id, t]));
      const groupById = new Map(dataset.groups.map((g) => [g.id, g]));
      const swById = new Map(dataset.software.map((s) => [s.id, s]));
      const tacById = new Map(dataset.tactics.map((t) => [t.id, t]));
      const mitById = new Map(dataset.mitigations.map((m) => [m.id, m]));

      const addTacticChord = (fromX: number, fromY: number, fromKey: string, tacticId: string) => {
        const sec = geometry.sectorMap.get(tacticId);
        if (!sec) return;
        const [tx, ty] = polarToXY(sec.midAngle, R_BRANCH_RING);
        chords.push({
          id: `ch-${fromKey}-${tacticId}`,
          fromX,
          fromY,
          toX: tx,
          toY: ty,
          sourceKey: fromKey,
          targetKey: keyOf('tactic', tacticId),
        });
      };

      const addTechChord = (fromX: number, fromY: number, fromKey: string, techId: string) => {
        const inner = geometry.innerMap.get(keyOf('technique', techId));
        const br = geometry.techBranchCoord.get(techId);
        if (inner) {
          chords.push({
            id: `ch-in-${fromKey}-${techId}`,
            fromX,
            fromY,
            toX: inner.x,
            toY: inner.y,
            sourceKey: fromKey,
            targetKey: keyOf('technique', techId),
          });
        } else if (br) {
          chords.push({
            id: `ch-br-${fromKey}-${techId}`,
            fromX,
            fromY,
            toX: br.x,
            toY: br.y,
            sourceKey: fromKey,
            targetKey: keyOf('technique', techId),
          });
        }
      };

      if (activeRef.kind === 'tactic') {
        const tac = tacById.get(activeRef.id);
        centerLabel = tac?.name ?? activeRef.id;
        litTactics.add(activeRef.id);

        dataset.techniques.forEach((t) => {
          if (t.tacticIds.includes(activeRef.id)) {
            litTechs.add(t.id);
            litKeys.add(keyOf('technique', t.id));
            const inner = geometry.innerMap.get(keyOf('technique', t.id));
            if (inner) {
              addTacticChord(inner.x, inner.y, keyOf('technique', t.id), activeRef.id);
            }
          }
        });
        if (lens !== 'techniques') {
          geometry.innerNodes.forEach((n) => {
            if (n.tacticIds.includes(activeRef.id)) {
              litKeys.add(keyOf(n.kind, n.id));
              addTacticChord(n.x, n.y, keyOf(n.kind, n.id), activeRef.id);
            }
          });
        }
      } else if (activeRef.kind === 'technique') {
        const tech = techById.get(activeRef.id);
        centerLabel = tech?.name ?? activeRef.id;
        litTechs.add(activeRef.id);

        if (tech) {
          // Include parent or sibling sub-techniques
          if (tech.parentId) {
            litTechs.add(tech.parentId);
            litKeys.add(keyOf('technique', tech.parentId));
          }
          dataset.techniques
            .filter((t) => t.parentId === tech.id)
            .forEach((sub) => {
              litTechs.add(sub.id);
              litKeys.add(keyOf('technique', sub.id));
            });

          tech.tacticIds.forEach((tid) => {
            litTactics.add(tid);
            litKeys.add(keyOf('tactic', tid));
          });

          const selfInner = geometry.innerMap.get(aKey);
          const selfBr = geometry.techBranchCoord.get(tech.id);
          const ox = selfInner?.x ?? selfBr?.x ?? 0;
          const oy = selfInner?.y ?? selfBr?.y ?? 0;

          tech.tacticIds.forEach((tid) => addTacticChord(ox, oy, aKey, tid));

          dataset.groups
            .filter((g) => g.techniqueIds.includes(tech.id))
            .forEach((g) => {
              litKeys.add(keyOf('group', g.id));
              const gi = geometry.innerMap.get(keyOf('group', g.id));
              if (gi) {
                addTechChord(gi.x, gi.y, keyOf('group', g.id), tech.id);
              }
            });

          dataset.software
            .filter((s) => s.techniqueIds.includes(tech.id))
            .forEach((s) => {
              litKeys.add(keyOf('software', s.id));
              const si = geometry.innerMap.get(keyOf('software', s.id));
              if (si) {
                addTechChord(si.x, si.y, keyOf('software', s.id), tech.id);
              }
            });
        }
      } else if (activeRef.kind === 'group') {
        const g = groupById.get(activeRef.id);
        centerLabel = g?.name ?? activeRef.id;
        const selfInner = geometry.innerMap.get(aKey);
        if (g) {
          g.techniqueIds.forEach((tid) => {
            litTechs.add(tid);
            litKeys.add(keyOf('technique', tid));
            const tech = techById.get(tid);
            tech?.tacticIds.forEach((tacId) => {
              litTactics.add(tacId);
              litKeys.add(keyOf('tactic', tacId));
            });
            if (selfInner) addTechChord(selfInner.x, selfInner.y, aKey, tid);
          });
          g.softwareIds.forEach((sid) => litKeys.add(keyOf('software', sid)));
        }
      } else if (activeRef.kind === 'software') {
        const s = swById.get(activeRef.id);
        centerLabel = s?.name ?? activeRef.id;
        const selfInner = geometry.innerMap.get(aKey);
        if (s) {
          s.techniqueIds.forEach((tid) => {
            litTechs.add(tid);
            litKeys.add(keyOf('technique', tid));
            const tech = techById.get(tid);
            tech?.tacticIds.forEach((tacId) => {
              litTactics.add(tacId);
              litKeys.add(keyOf('tactic', tacId));
            });
            if (selfInner) addTechChord(selfInner.x, selfInner.y, aKey, tid);
          });
          s.groupIds.forEach((gid) => litKeys.add(keyOf('group', gid)));
        }
      } else if (activeRef.kind === 'mitigation') {
        const m = mitById.get(activeRef.id);
        centerLabel = m?.name ?? activeRef.id;
        m?.techniqueIds.forEach((tid) => {
          litTechs.add(tid);
          litKeys.add(keyOf('technique', tid));
          techById.get(tid)?.tacticIds.forEach((tacId) => {
            litTactics.add(tacId);
            litKeys.add(keyOf('tactic', tacId));
          });
        });
      }

      return { isActive: true, litKeys, litTactics, litTechs, chords, centerId, centerLabel };
    }, [activeRef, dataset, geometry, lens]);

    // Calibrated semantic highlight: Signal Amber Gold default, muted entity tint for Groups/Software/Mitigations
    const activeAccent =
      activeRef?.kind === 'group'
        ? COLORS.group
        : activeRef?.kind === 'software'
        ? COLORS.software
        : activeRef?.kind === 'mitigation'
        ? COLORS.mitigation
        : COLORS.accent;
    const activeNodeSoft =
      activeRef?.kind === 'group'
        ? 'rgba(214, 123, 123, 0.22)'
        : activeRef?.kind === 'software'
        ? 'rgba(123, 179, 212, 0.22)'
        : activeRef?.kind === 'mitigation'
        ? 'rgba(114, 184, 154, 0.22)'
        : COLORS.accentSoftNode;

    // Wire D3 zoom & pan once
    useEffect(() => {
      const svgEl = svgRef.current;
      const gEl = zoomGRef.current;
      if (!svgEl || !gEl) return;

      const svg = d3.select(svgEl);
      const g = d3.select(gEl);

      const zoom = d3
        .zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.65, 4.2])
        .on('zoom', (event) => {
          g.attr('transform', event.transform.toString());
        });

      svg.call(zoom);
      zoomBehaviorRef.current = zoom;

      return () => {
        svg.on('.zoom', null);
      };
    }, []);

    const resetView = () => {
      if (!svgRef.current || !zoomBehaviorRef.current) return;
      d3.select(svgRef.current)
        .transition()
        .duration(260)
        .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
    };

    const zoomBy = (factor: number) => {
      if (!svgRef.current || !zoomBehaviorRef.current) return;
      d3.select(svgRef.current)
        .transition()
        .duration(180)
        .call(zoomBehaviorRef.current.scaleBy, factor);
    };

    useImperativeHandle(ref, () => ({
      resetView,
      focusNode: (target: SelectedEntityRef) => {
        const k = keyOf(target.kind, target.id);
        setPulseKey(k);
        window.setTimeout(() => {
          setPulseKey((curr) => (curr === k ? null : curr));
        }, 1700);

        if (!svgRef.current || !zoomBehaviorRef.current) return;

        let tx = 0;
        let ty = 0;
        let scale = 1.65;

        const inner = geometry.innerMap.get(k);
        if (inner) {
          tx = inner.x;
          ty = inner.y;
          scale = 1.85;
        } else if (target.kind === 'tactic') {
          const sec = geometry.sectorMap.get(target.id);
          if (sec) {
            [tx, ty] = polarToXY(sec.midAngle, R_OUTER * 0.72);
            scale = 1.45;
          }
        } else if (target.kind === 'technique') {
          const br = geometry.techBranchCoord.get(target.id);
          if (br) {
            tx = br.x;
            ty = br.y;
            scale = 1.85;
          }
        }

        const transform = d3.zoomIdentity.scale(scale).translate(-tx, -ty);
        d3.select(svgRef.current)
          .transition()
          .duration(420)
          .call(zoomBehaviorRef.current.transform, transform);
      },
    }));

    const arcGen = useMemo(() => d3.arc<d3.DefaultArcObject>(), []);
    const linkRadialGen = useMemo(
      () =>
        d3
          .linkRadial<{ source: [number, number]; target: [number, number] }, [number, number]>()
          .angle((d) => d[0])
          .radius((d) => d[1]),
      []
    );

    const buildChordPath = (c: ChordEdge) => {
      // Pull control point toward origin (0,0) for classic radar chord arc
      const mx = (c.fromX + c.toX) * 0.22;
      const my = (c.fromY + c.toY) * 0.22;
      return `M${c.fromX.toFixed(1)},${c.fromY.toFixed(1)} Q${mx.toFixed(1)},${my.toFixed(1)} ${c.toX.toFixed(1)},${c.toY.toFixed(1)}`;
    };

    const truncateCenter = (text: string, max = 18) =>
      text.length > max ? `${text.slice(0, max - 1)}…` : text;

    return (
      <div className="relative flex h-full w-full items-center justify-center overflow-hidden">
        <svg
          ref={svgRef}
          viewBox="-580 -410 1160 820"
          className="h-full w-full max-w-[1440px] cursor-grab select-none active:cursor-grabbing"
          role="img"
          aria-label={`Interactive radial MITRE ATT&CK blueprint map for ${domain} domain`}
          onClick={(e) => {
            if (e.target === svgRef.current) {
              onSelect(null);
            }
          }}
          onDoubleClick={(e) => {
            if (e.target === svgRef.current) resetView();
          }}
        >
          <g ref={zoomGRef}>
            {/* Subtle structural concentric drafting rings */}
            {[R_OUTER, R_BRANCH_RING, R_PARENT_RING, R_PACK_OUTER].map((r, i) => (
              <circle
                key={r}
                cx={0}
                cy={0}
                r={r}
                fill="none"
                stroke={i === 0 ? COLORS.line : COLORS.lineSoft}
                strokeWidth={i === 0 ? 1 : 0.75}
                strokeDasharray={i === 2 ? '2, 5' : undefined}
                pointerEvents="none"
              />
            ))}

            {/* Faint drafting crosshairs extending past outer ring */}
            <line x1={-R_OUTER - 18} x2={R_OUTER + 18} y1={0} y2={0} stroke={COLORS.lineSoft} strokeWidth={0.75} pointerEvents="none" />
            <line x1={0} x2={0} y1={-R_OUTER - 18} y2={R_OUTER + 18} stroke={COLORS.lineSoft} strokeWidth={0.75} pointerEvents="none" />

            {/* Outer sector divider ticks */}
            {geometry.sectors.map((sec) => {
              const [x1, y1] = polarToXY(sec.startAngle, R_OUTER - 4);
              const [x2, y2] = polarToXY(sec.startAngle, R_OUTER + 6);
              return (
                <line
                  key={`tick-${sec.id}`}
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke={COLORS.line}
                  strokeWidth={1}
                  pointerEvents="none"
                />
              );
            })}

            {/* Layer 1: Outer callout labels & dashed leader lines */}
            <g className="layer-callouts">
              {geometry.sectors.map((sec) => {
                const isLit = !highlight.isActive || highlight.litTactics.has(sec.id);
                const isAccent = highlight.isActive && highlight.litTactics.has(sec.id);
                const leaderD = `M${sec.anchorX.toFixed(1)},${sec.anchorY.toFixed(1)} L${sec.elbowX.toFixed(1)},${sec.labelY.toFixed(1)} L${(sec.labelSide === 'right' ? sec.labelX - 8 : sec.labelX + 8).toFixed(1)},${sec.labelY.toFixed(1)}`;
                const arcD = arcGen({
                  innerRadius: R_OUTER - 2,
                  outerRadius: R_OUTER + 2,
                  startAngle: sec.startAngle,
                  endAngle: sec.endAngle,
                });

                return (
                  <g
                    key={sec.id}
                    className="cursor-pointer transition-opacity duration-150"
                    style={{ opacity: isLit ? 1 : 0.15 }}
                    onMouseEnter={() => setHovered({ kind: 'tactic', id: sec.id })}
                    onMouseLeave={() => setHovered(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect({ kind: 'tactic', id: sec.id });
                    }}
                  >
                    {/* Active sector perimeter highlight arc */}
                    {arcD && (
                      <path
                        d={arcD}
                        fill={isAccent ? activeAccent : COLORS.line}
                        opacity={isAccent ? 1 : 0.65}
                      />
                    )}

                    {/* Dashed leader line */}
                    <path
                      d={leaderD}
                      fill="none"
                      stroke={isAccent ? activeAccent : COLORS.line}
                      strokeWidth={isAccent ? 1.15 : 0.9}
                      strokeDasharray="2, 4"
                    />

                    {/* Anchor dot on perimeter */}
                    <circle
                      cx={sec.anchorX}
                      cy={sec.anchorY}
                      r={isAccent ? 2.8 : 2}
                      fill={isAccent ? activeAccent : COLORS.muted}
                    />

                    {/* Monospace drafting callout */}
                    <text
                      x={sec.labelX}
                      y={sec.labelY - 3}
                      textAnchor={sec.labelSide === 'right' ? 'start' : 'end'}
                      fontFamily="var(--font-sans)"
                      fontSize={11.5}
                      fontWeight={isAccent ? 600 : 500}
                      fill={COLORS.ink}
                    >
                      {sec.name}
                    </text>
                    <text
                      x={sec.labelX}
                      y={sec.labelY + 11}
                      textAnchor={sec.labelSide === 'right' ? 'start' : 'end'}
                      fontFamily="var(--font-mono)"
                      fontSize={9.5}
                      fill={isAccent ? activeAccent : COLORS.muted}
                    >
                      {sec.id}: {sec.displayCount} tech
                    </text>
                  </g>
                );
              })}
            </g>

            {/* Layer 2: Outer circular inward histogram bars */}
            <g className="layer-histogram">
              {geometry.histBars.map((bar) => {
                const isBarLit =
                  !highlight.isActive ||
                  highlight.litTactics.has(bar.tacticId) ||
                  (bar.techId ? highlight.litTechs.has(bar.techId) : false);
                const isBarAccent =
                  highlight.isActive &&
                  (bar.techId
                    ? highlight.litTechs.has(bar.techId)
                    : highlight.litTactics.has(bar.tacticId));
                const d = arcGen({
                  innerRadius: bar.innerR,
                  outerRadius: bar.outerR,
                  startAngle: bar.startAngle,
                  endAngle: bar.endAngle,
                });
                if (!d) return null;
                return (
                  <path
                    key={bar.id}
                    d={d}
                    fill={isBarAccent ? activeAccent : COLORS.lineBar}
                    opacity={isBarLit ? (isBarAccent ? 0.95 : 0.72) : 0.12}
                    className="cursor-pointer transition-opacity duration-150"
                    onMouseEnter={() =>
                      bar.techId
                        ? setHovered({ kind: 'technique', id: bar.techId })
                        : setHovered({ kind: 'tactic', id: bar.tacticId })
                    }
                    onMouseLeave={() => setHovered(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      if (bar.techId) {
                        onSelect({ kind: 'technique', id: bar.techId });
                      } else {
                        onSelect({ kind: 'tactic', id: bar.tacticId });
                      }
                    }}
                  />
                );
              })}
            </g>

            {/* Layer 3: Curved radial branching splines (Tactic -> Parent -> Sub-technique) */}
            <g className="layer-branches" pointerEvents="none">
              {geometry.branchLinks.map((bl) => {
                const isLit =
                  !highlight.isActive ||
                  highlight.litTechs.has(bl.techId) ||
                  highlight.litTactics.has(bl.tacticId);
                const isAccent = highlight.isActive && highlight.litTechs.has(bl.techId);
                const d = linkRadialGen({ source: bl.source, target: bl.target }) ?? '';
                return (
                  <path
                    key={bl.id}
                    d={d}
                    fill="none"
                    stroke={isAccent ? activeAccent : COLORS.line}
                    strokeWidth={isAccent ? 1.15 : 0.75}
                    opacity={isLit ? (isAccent ? 0.95 : 0.65) : 0.1}
                    className="transition-opacity duration-150"
                  />
                );
              })}

              {geometry.branchPoints.map((bp, i) => {
                const isAccent = highlight.isActive && highlight.litTechs.has(bp.id);
                const isLit =
                  !highlight.isActive ||
                  highlight.litTechs.has(bp.id) ||
                  highlight.litTactics.has(bp.tacticId);
                return (
                  <circle
                    key={`bp-${bp.tacticId}-${bp.id}-${i}`}
                    cx={bp.x}
                    cy={bp.y}
                    r={bp.parentId ? 1.8 : 2.5}
                    fill={isAccent ? activeAccent : COLORS.lineBar}
                    opacity={isLit ? 1 : 0.12}
                  />
                );
              })}
            </g>

            {/* Ambient constant-speed data-flow particles along radial branching splines */}
            {particlesEnabled && (
              <g className="layer-ambient-particles" pointerEvents="none">
                {geometry.branchLinks.slice(0, 72).map((bl, idx) => {
                  const isLit =
                    !highlight.isActive ||
                    highlight.litTechs.has(bl.techId) ||
                    highlight.litTactics.has(bl.tacticId);
                  const isAccent = highlight.isActive && highlight.litTechs.has(bl.techId);
                  const pathD = linkRadialGen({ source: bl.source, target: bl.target });
                  if (!pathD) return null;
                  const [sx, sy] = polarToXY(bl.source[0], bl.source[1]);
                  const [tx, ty] = polarToXY(bl.target[0], bl.target[1]);
                  const approxLen = Math.max(20, Math.hypot(tx - sx, ty - sy) * 1.15);
                  const dur = approxLen / 34;
                  const beginOffset = -((idx * 0.43) % dur);

                  return (
                    <circle
                      key={`pt-${bl.id}`}
                      r={isAccent ? 1.7 : 1.35}
                      fill={isAccent ? activeAccent : COLORS.ink}
                      opacity={isLit ? (isAccent ? 0.9 : 0.46) : 0.08}
                    >
                      <animateMotion
                        dur={`${dur.toFixed(2)}s`}
                        begin={`${beginOffset.toFixed(2)}s`}
                        repeatCount="indefinite"
                        calcMode="linear"
                        path={pathD}
                      />
                    </circle>
                  );
                })}
              </g>
            )}

            {/* Layer 5 (drawn underneath inner nodes): Curved kill-chain cross-highlight chords */}
            {highlight.chords.length > 0 && (
              <g className="layer-chords" pointerEvents="none">
                {highlight.chords.map((c, idx) => {
                  const chordD = buildChordPath(c);
                  const approxLen = Math.max(36, Math.hypot(c.toX - c.fromX, c.toY - c.fromY) * 1.14);
                  const dur = approxLen / 64;
                  const beginOffset = -((idx * 0.29) % dur);

                  return (
                    <g key={c.id}>
                      <path
                        d={chordD}
                        fill="none"
                        stroke={activeAccent}
                        strokeWidth={1.1}
                        strokeOpacity={0.78}
                      />
                      {particlesEnabled && (
                        <g>
                          <circle r={3.6} fill={activeAccent} opacity={0.24}>
                            <animateMotion
                              dur={`${dur.toFixed(2)}s`}
                              begin={`${beginOffset.toFixed(2)}s`}
                              repeatCount="indefinite"
                              calcMode="linear"
                              path={chordD}
                            />
                          </circle>
                          <circle r={1.85} fill={COLORS.ink} opacity={0.95}>
                            <animateMotion
                              dur={`${dur.toFixed(2)}s`}
                              begin={`${beginOffset.toFixed(2)}s`}
                              repeatCount="indefinite"
                              calcMode="linear"
                              path={chordD}
                            />
                          </circle>
                        </g>
                      )}
                    </g>
                  );
                })}
              </g>
            )}

            {/* Layer 4: Tightly packed inner nodes (Techniques / Threat Groups / Software) */}
            <g className="layer-inner-nodes">
              {geometry.innerNodes.map((n) => {
                const nKey = keyOf(n.kind, n.id);
                const isSelected = selected?.kind === n.kind && selected.id === n.id;
                const isHovered = hovered?.kind === n.kind && hovered.id === n.id;
                const isLit = !highlight.isActive || highlight.litKeys.has(nKey);
                const isAccent = highlight.isActive && highlight.litKeys.has(nKey);
                const showPulse = pulseKey === nKey;

                return (
                  <g
                    key={nKey}
                    transform={`translate(${n.x.toFixed(1)},${n.y.toFixed(1)})`}
                    className="cursor-pointer transition-opacity duration-150"
                    style={{ opacity: isLit ? 1 : 0.15 }}
                    onMouseEnter={() => setHovered({ kind: n.kind, id: n.id })}
                    onMouseLeave={() => setHovered(null)}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelect({ kind: n.kind, id: n.id });
                    }}
                  >
                    {showPulse && (
                      <circle
                        r={n.r + 2}
                        fill="none"
                        stroke={activeAccent}
                        strokeWidth={1.8}
                        className="bp-pulse-ring"
                        pointerEvents="none"
                      />
                    )}
                    <circle
                      r={n.r}
                      fill={
                        isSelected || isHovered
                          ? activeAccent
                          : isAccent
                          ? activeNodeSoft
                          : n.isParent
                          ? COLORS.nodeFillBright
                          : COLORS.nodeFill
                      }
                      stroke={
                        isSelected || isHovered || isAccent ? activeAccent : COLORS.lineBar
                      }
                      strokeWidth={isSelected || isHovered ? 1.5 : 1}
                    />
                    {n.r >= 10 && (
                      <text
                        y={lens === 'techniques' ? 2.8 : -1}
                        textAnchor="middle"
                        fontFamily="var(--font-mono)"
                        fontSize={lens === 'techniques' ? 6.2 : n.r >= 20 ? 7.8 : 6.6}
                        fontWeight={500}
                        fill={isSelected || isHovered ? COLORS.bg : COLORS.ink}
                        pointerEvents="none"
                      >
                        {n.id}
                      </text>
                    )}
                    {lens !== 'techniques' && n.r >= 16 && (
                      <text
                        y={8.5}
                        textAnchor="middle"
                        fontFamily="var(--font-sans)"
                        fontSize={Math.min(7.5, n.r * 0.34)}
                        fill={isSelected || isHovered ? COLORS.bg : COLORS.muted}
                        pointerEvents="none"
                      >
                        {n.label.length > 10 ? `${n.label.slice(0, 9)}…` : n.label}
                      </text>
                    )}
                  </g>
                );
              })}
            </g>

            {/* Center drafting '+' crosshair & dynamic active readout */}
            <g className="layer-center-hud" pointerEvents="none">
              <circle
                cx={0}
                cy={0}
                r={R_CORE_CLEAR}
                fill="rgba(8, 12, 18, 0.90)"
                stroke={highlight.isActive ? activeAccent : COLORS.line}
                strokeWidth={0.95}
              />
              {!highlight.isActive ? (
                <>
                  <line x1={-8} x2={8} y1={0} y2={0} stroke={COLORS.muted} strokeWidth={1} />
                  <line x1={0} x2={0} y1={-8} y2={8} stroke={COLORS.muted} strokeWidth={1} />
                  <text
                    y={21}
                    textAnchor="middle"
                    fontFamily="var(--font-mono)"
                    fontSize={6.8}
                    letterSpacing="0.14em"
                    fill={COLORS.muted}
                  >
                    {domain.toUpperCase()}
                  </text>
                </>
              ) : (
                <>
                  <line x1={-5} x2={5} y1={-16} y2={-16} stroke={activeAccent} strokeWidth={0.95} />
                  <line x1={0} x2={0} y1={-21} y2={-11} stroke={activeAccent} strokeWidth={0.95} />
                  <text
                    y={-1}
                    textAnchor="middle"
                    fontFamily="var(--font-mono)"
                    fontSize={8.5}
                    fontWeight={600}
                    fill={activeAccent}
                  >
                    {highlight.centerId}
                  </text>
                  <text
                    y={11}
                    textAnchor="middle"
                    fontFamily="var(--font-sans)"
                    fontSize={6.8}
                    fill={COLORS.ink}
                  >
                    {truncateCenter(highlight.centerLabel, 13)}
                  </text>
                </>
              )}
            </g>
          </g>
        </svg>

        {/* Minimal drafting zoom controls anchored bottom-right */}
        <div className="absolute right-5 bottom-4 flex items-center gap-1">
          <button
            type="button"
            onClick={() => zoomBy(1.3)}
            aria-label="Zoom in"
            title="Zoom in"
            className="flex h-7 w-7 items-center justify-center rounded-full border transition-colors hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
            style={{ backgroundColor: 'rgba(8, 12, 18, 0.88)', borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => zoomBy(0.77)}
            aria-label="Zoom out"
            title="Zoom out"
            className="flex h-7 w-7 items-center justify-center rounded-full border transition-colors hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
            style={{ backgroundColor: 'rgba(8, 12, 18, 0.88)', borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={resetView}
            aria-label="Reset zoom"
            title="Reset zoom"
            className="flex h-7 w-7 items-center justify-center rounded-full border transition-colors hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
            style={{ backgroundColor: 'rgba(8, 12, 18, 0.88)', borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <RotateCcw className="h-3 w-3" />
          </button>
        </div>
      </div>
    );
  }
);
