import * as d3 from 'd3';
import type {
  AttackGroup,
  AttackMapDataset,
  AttackTactic,
  AttackTechnique,
  MapDomain,
  MapLens,
  SharedTacticLink,
} from '../types/attackMap.ts';
import { getTacticColorMeta } from './tacticColors.ts';

export interface TacticSectorLayout {
  tactic: AttackTactic;
  startAngle: number;
  endAngle: number;
  midAngle: number;
  arcPath: string;
  nodeX: number;
  nodeY: number;
  nodeRadius: number;
  anchorX: number;
  anchorY: number;
  elbowX: number;
  elbowY: number;
  labelX: number;
  labelY: number;
  labelSide: 'left' | 'right';
  labelAnchor: 'start' | 'middle' | 'end';
  displayName: string;
  metaText: string;
  leaderPath: string;
  kevCount: number;
  color: string;
  phaseLabel: string;
}

export interface TechniqueBarLayout {
  key: string;
  tacticId: string;
  technique: AttackTechnique;
  startAngle: number;
  endAngle: number;
  midAngle: number;
  innerR: number;
  outerR: number;
  anchorX: number;
  anchorY: number;
  arcPath: string;
  hasKev: boolean;
  color: string;
}

export interface ThreatGroupNodeLayout {
  group: AttackGroup;
  angle: number;
  x: number;
  y: number;
  radius: number;
  officialTechIds: Set<string>;
  inferredTechIds: Set<string>;
  inferredViaByTech: Map<string, string[]>;
  officialCount: number;
  inferredCount: number;
  shortLabel: string;
  labelX: number;
  labelY: number;
  labelAnchor: 'start' | 'middle' | 'end';
}

export interface BundledLinkLayout {
  id: string;
  sourceTacticId: string;
  targetTacticId: string;
  sharedTechniqueIds: string[];
  weight: number;
  pathD: string;
  lengthEstimate: number;
}

export interface RadialMapGeometry {
  width: number;
  height: number;
  cx: number;
  cy: number;
  outerRingR: number;
  outerRingThickness: number;
  barOuterR: number;
  barInnerMinR: number;
  tacticNodeR: number;
  groupRingR: number;
  reticleR: number;
  coreGuideR: number;
  isCompact: boolean;
  isPhone: boolean;
  sectors: TacticSectorLayout[];
  techniqueBars: TechniqueBarLayout[];
  groupNodes: ThreatGroupNodeLayout[];
  bundledLinks: BundledLinkLayout[];
  lensEntityCounts: Map<string, number>;
}

/**
 * D3 radial convention: angle 0 at 12 o'clock, increasing clockwise -> SVG (x, y)
 */
export function polarToXY(angle: number, radius: number): [number, number] {
  return [Math.sin(angle) * radius, -Math.cos(angle) * radius];
}

function relaxSideLabels(
  items: Array<{ id: string; rawY: number }>,
  minGap: number,
  minY: number,
  maxY: number
): Map<string, number> {
  const sorted = [...items].sort((a, b) => a.rawY - b.rawY);
  const ys = sorted.map((it) => Math.max(minY, Math.min(maxY, it.rawY)));

  // Forward pass to push overlapping labels apart
  for (let i = 1; i < ys.length; i++) {
    if (ys[i] - ys[i - 1] < minGap) {
      ys[i] = ys[i - 1] + minGap;
    }
  }

  // Clamp bottom bound and shift upward if overflowing
  if (ys.length > 0 && ys[ys.length - 1] > maxY) {
    ys[ys.length - 1] = maxY;
    for (let i = ys.length - 2; i >= 0; i--) {
      if (ys[i + 1] - ys[i] < minGap) {
        ys[i] = ys[i + 1] - minGap;
      }
    }
  }

  // Clamp top bound and distribute softly if still tight
  if (ys.length > 0 && ys[0] < minY) {
    ys[0] = minY;
    for (let i = 1; i < ys.length; i++) {
      if (ys[i] - ys[i - 1] < minGap) {
        ys[i] = ys[i - 1] + minGap;
      }
    }
  }

  const out = new Map<string, number>();
  sorted.forEach((it, idx) => out.set(it.id, ys[idx]));
  return out;
}

/**
 * Computes pure D3 radial geometry in CSS-pixel coordinate space so every rendered
 * label stays >= 12px on screen with zero overlaps or viewport clipping.
 */
export function computeRadialLayout(params: {
  dataset: AttackMapDataset;
  domain: MapDomain;
  lens: MapLens;
  kevTechIds: Set<string>;
  kevOnly: boolean;
  width: number;
  height: number;
  selectedGroupId?: string | null;
}): RadialMapGeometry {
  const { dataset, domain, lens, kevTechIds, kevOnly, width, height, selectedGroupId } = params;
  const isPhone = width < 640;
  const safeW = isPhone ? Math.max(300, width) : Math.max(640, width);
  const safeH = isPhone ? Math.max(320, height) : Math.max(460, height);
  const isCompact = !isPhone && safeW < 1200;

  // Reserve margins: phone mode uses polar TA#### labels + compact top/bottom breathing room; tablet/desktop uses side elbow columns
  const labelSideReserve = isPhone ? 68 : isCompact ? 196 : 254;
  const topReserve = isPhone ? 64 : isCompact ? 36 : 44;
  const bottomHudReserve = isPhone ? 54 : isCompact ? 78 : 88;
  const usableH = Math.max(isPhone ? 200 : 300, safeH - topReserve - bottomHudReserve);

  const maxRadiusByW = (safeW - labelSideReserve * 2) / 2;
  const maxRadiusByH = usableH / 2 - (isPhone ? 26 : 0);
  const outerRingR = isPhone
    ? Math.max(88, Math.min(200, Math.min(maxRadiusByW, maxRadiusByH)))
    : Math.max(128, Math.min(286, Math.min(maxRadiusByW, maxRadiusByH)));
  const outerRingThickness = isPhone ? 12 : isCompact ? 11 : 13;
  const barOuterR = outerRingR - outerRingThickness - (isPhone ? 4 : 5);
  const barMaxLen = isPhone
    ? Math.max(18, outerRingR * 0.22)
    : Math.max(26, outerRingR * 0.21);
  const barInnerMinR = barOuterR - barMaxLen;
  const tacticNodeR = barInnerMinR - (isPhone ? 12 : isCompact ? 17 : 23);
  const coreGuideR = Math.max(isPhone ? 30 : 44, tacticNodeR * (isPhone ? 0.45 : 0.49));
  const reticleR = isPhone
    ? Math.max(29, Math.min(46, Math.min(coreGuideR + 6, tacticNodeR - 9)))
    : Math.max(54, Math.min(64, coreGuideR + 10));
  const groupRingR = Math.round(reticleR + (tacticNodeR - reticleR) * 0.54);

  const cx = safeW / 2;
  const cy = topReserve + usableH / 2;

  const domainTactics = [...dataset.tactics]
    .filter((t) => t.domain === domain)
    .sort((a, b) => a.order - b.order);

  // Build technique map per tactic (parent techniques drive radial bars)
  const parentTechsByTactic = new Map<string, AttackTechnique[]>();
  for (const tac of domainTactics) parentTechsByTactic.set(tac.id, []);

  let globalMaxSubs = 1;
  for (const tech of dataset.techniques) {
    if (!tech.domains.includes(domain) || tech.parentId) continue;
    if (kevOnly && !kevTechIds.has(tech.id)) continue;
    globalMaxSubs = Math.max(globalMaxSubs, tech.subTechniqueCount);
    for (const tacId of tech.tacticIds) {
      const bucket = parentTechsByTactic.get(tacId);
      if (bucket) bucket.push(tech);
    }
  }

  // Sort each tactic's techniques by sub-technique count descending so the histogram silhouette reads cleanly
  for (const bucket of parentTechsByTactic.values()) {
    bucket.sort((a, b) => b.subTechniqueCount - a.subTechniqueCount || a.id.localeCompare(b.id));
  }

  // Lens entity counts per tactic (Threat Groups or Software reaching each tactic)
  const techToTactics = new Map<string, string[]>();
  for (const tech of dataset.techniques) {
    if (!tech.domains.includes(domain)) continue;
    techToTactics.set(tech.id, tech.tacticIds);
  }
  const lensEntityCounts = new Map<string, number>();
  for (const tac of domainTactics) lensEntityCounts.set(tac.id, 0);

  if (lens === 'groups') {
    for (const g of dataset.groups) {
      if (!g.domains.includes(domain)) continue;
      const hitTactics = new Set<string>();
      for (const tid of g.techniqueIds) {
        for (const tacId of techToTactics.get(tid) ?? []) hitTactics.add(tacId);
      }
      hitTactics.forEach((tacId) => lensEntityCounts.set(tacId, (lensEntityCounts.get(tacId) ?? 0) + 1));
    }
  } else if (lens === 'software') {
    for (const s of dataset.software) {
      if (!s.domains.includes(domain)) continue;
      const hitTactics = new Set<string>();
      for (const tid of s.techniqueIds) {
        for (const tacId of techToTactics.get(tid) ?? []) hitTactics.add(tacId);
      }
      hitTactics.forEach((tacId) => lensEntityCounts.set(tacId, (lensEntityCounts.get(tacId) ?? 0) + 1));
    }
  }

  const sectorCount = Math.max(1, domainTactics.length);
  const fullCircle = Math.PI * 2;
  const sectorPad = 0.028;
  const sectorSpan = fullCircle / sectorCount;

  const arcGen = d3.arc<{
    innerRadius: number;
    outerRadius: number;
    startAngle: number;
    endAngle: number;
  }>();

  const barScale = d3.scaleSqrt().domain([0, globalMaxSubs]).range([6, barMaxLen]);

  // Preliminary label anchors
  const leftRaw: Array<{ id: string; rawY: number }> = [];
  const rightRaw: Array<{ id: string; rawY: number }> = [];

  const preliminary = domainTactics.map((tactic, idx) => {
    const startAngle = idx * sectorSpan + sectorPad / 2;
    const endAngle = (idx + 1) * sectorSpan - sectorPad / 2;
    const midAngle = (startAngle + endAngle) / 2;
    const [anchorX, anchorY] = polarToXY(midAngle, outerRingR + 3);
    const [nodeX, nodeY] = polarToXY(midAngle, tacticNodeR);
    const labelSide: 'left' | 'right' = Math.sin(midAngle) >= 0 ? 'right' : 'left';
    if (labelSide === 'right') rightRaw.push({ id: tactic.id, rawY: anchorY });
    else leftRaw.push({ id: tactic.id, rawY: anchorY });

    const techs = parentTechsByTactic.get(tactic.id) ?? [];
    const kevCount = techs.filter((t) => kevTechIds.has(t.id)).length;
    return { tactic, startAngle, endAngle, midAngle, anchorX, anchorY, nodeX, nodeY, labelSide, techs, kevCount };
  });

  const minLabelGap = isCompact ? 38 : 44;
  const minY = -(cy - 26);
  const maxY = usableH / 2 - 12;
  const rightRelaxed = relaxSideLabels(rightRaw, minLabelGap, minY, maxY);
  const leftRelaxed = relaxSideLabels(leftRaw, minLabelGap, minY, maxY);

  const labelColumnOffset = outerRingR + (isCompact ? 22 : 36);
  const sectors: TacticSectorLayout[] = [];
  const techniqueBars: TechniqueBarLayout[] = [];
  const nodePosByTactic = new Map<string, [number, number]>();

  for (const item of preliminary) {
    const arcPath =
      arcGen({
        innerRadius: outerRingR - outerRingThickness,
        outerRadius: outerRingR,
        startAngle: item.startAngle,
        endAngle: item.endAngle,
      }) ?? '';

    const sinA = Math.sin(item.midAngle);
    const cosA = Math.cos(item.midAngle);
    let elbowX: number;
    let elbowY: number;
    let labelX: number;
    let labelY: number;
    let labelAnchor: 'start' | 'middle' | 'end';
    let leaderPath: string;

    if (isPhone) {
      // Polar outward tick + compact TA#### ID label so all 14 tactics sit cleanly inside narrow phone widths
      const [tickX, tickY] = polarToXY(item.midAngle, outerRingR + 9);
      const [lx, ly] = polarToXY(item.midAngle, outerRingR + 14);
      elbowX = tickX;
      elbowY = tickY;
      labelX = lx;
      labelY = ly + (cosA > 0.65 ? -2 : cosA < -0.65 ? 10 : 4);
      labelAnchor = Math.abs(sinA) < 0.28 ? 'middle' : sinA >= 0 ? 'start' : 'end';
      leaderPath = `M ${item.anchorX.toFixed(1)},${item.anchorY.toFixed(1)} L ${tickX.toFixed(1)},${tickY.toFixed(1)}`;
    } else {
      const relaxedY =
        (item.labelSide === 'right' ? rightRelaxed.get(item.tactic.id) : leftRelaxed.get(item.tactic.id)) ??
        item.anchorY;
      const dir = item.labelSide === 'right' ? 1 : -1;
      labelX = dir * labelColumnOffset;
      labelY = relaxedY;
      labelAnchor = item.labelSide === 'right' ? 'start' : 'end';

      // Gentle drafting elbow between outer perimeter anchor and relaxed label
      const radialDist = outerRingR + (isCompact ? 11 : 16);
      [elbowX, elbowY] = polarToXY(item.midAngle, radialDist);
      leaderPath = `M ${item.anchorX.toFixed(1)},${item.anchorY.toFixed(1)} L ${elbowX.toFixed(1)},${labelY.toFixed(1)} L ${(labelX - dir * 6).toFixed(1)},${labelY.toFixed(1)}`;
    }

    const displayCount =
      lens === 'techniques'
        ? kevOnly
          ? item.kevCount
          : item.tactic.parentTechniqueCount
        : lensEntityCounts.get(item.tactic.id) ?? 0;

    const unitLabel =
      lens === 'techniques' ? (kevOnly ? 'KEV' : 'tech') : lens === 'groups' ? 'grp' : 'sw';

    const displayName = isPhone
      ? item.tactic.id
      : isCompact
      ? item.tactic.shortName
      : item.tactic.name;
    const metaText = `${item.tactic.id} · ${displayCount} ${unitLabel}`;

    const maxTacticParent = Math.max(
      1,
      ...domainTactics.map((t) =>
        lens === 'techniques' ? t.parentTechniqueCount : lensEntityCounts.get(t.id) ?? 1
      )
    );
    const nodeVal =
      lens === 'techniques'
        ? item.tactic.parentTechniqueCount
        : lensEntityCounts.get(item.tactic.id) ?? 0;
    const nodeRadius =
      (isPhone ? 4.0 : 5.0) + Math.sqrt(nodeVal / maxTacticParent) * (isPhone ? 2.8 : isCompact ? 4.0 : 5.2);

    const colorMeta = getTacticColorMeta(item.tactic);

    nodePosByTactic.set(item.tactic.id, [item.nodeX, item.nodeY]);

    sectors.push({
      tactic: item.tactic,
      startAngle: item.startAngle,
      endAngle: item.endAngle,
      midAngle: item.midAngle,
      arcPath,
      nodeX: item.nodeX,
      nodeY: item.nodeY,
      nodeRadius,
      anchorX: item.anchorX,
      anchorY: item.anchorY,
      elbowX,
      elbowY,
      labelX,
      labelY,
      labelSide: item.labelSide,
      labelAnchor,
      displayName,
      metaText,
      leaderPath,
      kevCount: item.kevCount,
      color: colorMeta.hex,
      phaseLabel: colorMeta.phaseLabel,
    });

    // Technique bars inside this tactic sector (length encodes sub-technique count)
    const count = item.techs.length;
    if (count > 0) {
      const usableSpan = item.endAngle - item.startAngle;
      const step = usableSpan / count;
      const barPad = Math.min(0.004, step * 0.22);

      item.techs.forEach((tech, ti) => {
        const bStart = item.startAngle + ti * step + barPad / 2;
        const bEnd = Math.max(bStart + 0.0025, item.startAngle + (ti + 1) * step - barPad / 2);
        const bMid = (bStart + bEnd) / 2;
        const len = barScale(tech.subTechniqueCount);
        const innerR = Math.max(barInnerMinR, barOuterR - len);
        const [anchorX, anchorY] = polarToXY(bMid, innerR);
        const barPath =
          arcGen({
            innerRadius: innerR,
            outerRadius: barOuterR,
            startAngle: bStart,
            endAngle: bEnd,
          }) ?? '';
        if (!barPath) return;

        techniqueBars.push({
          key: `${item.tactic.id}:${tech.id}`,
          tacticId: item.tactic.id,
          technique: tech,
          startAngle: bStart,
          endAngle: bEnd,
          midAngle: bMid,
          innerR,
          outerR: barOuterR,
          anchorX,
          anchorY,
          arcPath: barPath,
          hasKev: kevTechIds.has(tech.id),
          color: colorMeta.hex,
        });
      });
    }
  }

  // Curved bundled links between tactics that share techniques (or share entities under Groups/Software lens)
  const bundleCurve = d3
    .line<[number, number]>()
    .x((d) => d[0])
    .y((d) => d[1])
    .curve(d3.curveBundle.beta(0.76));

  let sourceLinks: SharedTacticLink[] = dataset.sharedTacticLinks.filter((l) => l.domain === domain);
  if (kevOnly) {
    sourceLinks = sourceLinks
      .map((l) => {
        const filtered = l.sharedTechniqueIds.filter((tid) => kevTechIds.has(tid));
        return { ...l, sharedTechniqueIds: filtered, weight: filtered.length };
      })
      .filter((l) => l.weight > 0);
  }

  const bundledLinks: BundledLinkLayout[] = [];
  for (const link of sourceLinks) {
    const p1 = nodePosByTactic.get(link.sourceTacticId);
    const p2 = nodePosByTactic.get(link.targetTacticId);
    if (!p1 || !p2) continue;

    // Pull midpoint subtly toward center so links bundle naturally around the core
    const midX = (p1[0] + p2[0]) * 0.22;
    const midY = (p1[1] + p2[1]) * 0.22;
    const pathD = bundleCurve([p1, [midX, midY], p2]) ?? '';
    const lengthEstimate = Math.max(40, Math.hypot(p2[0] - p1[0], p2[1] - p1[1]) * 1.15);

    bundledLinks.push({
      id: link.id,
      sourceTacticId: link.sourceTacticId,
      targetTacticId: link.targetTacticId,
      sharedTechniqueIds: link.sharedTechniqueIds,
      weight: link.weight,
      pathD,
      lengthEstimate,
    });
  }

  // Threat group nodes arranged cleanly along an inner ring between center reticle and tactic nodes.
  // Each group carries BOTH:
  //   - officialTechIds: direct STIX group -> technique mappings (rendered solid)
  //   - inferredTechIds: indirect group -> software -> technique mappings not already direct (rendered dashed)
  const swById = new Map(dataset.software.map((s) => [s.id, s]));
  const visibleParentTechIds = new Set(techniqueBars.map((b) => b.technique.id));

  const eligibleGroups = dataset.groups
    .filter((g) => g.domains.includes(domain))
    .map((group) => {
      const officialTechIds = new Set<string>();
      for (const tid of group.techniqueIds) {
        const parent = tid.split('.')[0];
        if (visibleParentTechIds.has(parent)) officialTechIds.add(parent);
      }
      const inferredTechIds = new Set<string>();
      const inferredViaByTech = new Map<string, string[]>();
      for (const sid of group.softwareIds) {
        const sw = swById.get(sid);
        if (!sw) continue;
        for (const tid of sw.techniqueIds) {
          const parent = tid.split('.')[0];
          if (!visibleParentTechIds.has(parent) || officialTechIds.has(parent)) continue;
          inferredTechIds.add(parent);
          const list = inferredViaByTech.get(parent) ?? [];
          if (!list.includes(sw.name) && list.length < 3) {
            list.push(sw.name);
            inferredViaByTech.set(parent, list);
          }
        }
      }
      const totalScore = officialTechIds.size * 2 + inferredTechIds.size;
      return {
        group,
        officialTechIds,
        inferredTechIds,
        inferredViaByTech,
        officialCount: officialTechIds.size,
        inferredCount: inferredTechIds.size,
        totalScore,
      };
    })
    .filter((item) => item.officialCount > 0 || item.inferredCount > 0 || item.group.id === selectedGroupId)
    .sort((a, b) => b.totalScore - a.totalScore || a.group.id.localeCompare(b.group.id));

  let maxGroups = 0;
  if (lens === 'groups') {
    maxGroups = isPhone ? (outerRingR >= 108 ? 8 : 0) : isCompact ? 12 : 16;
  } else if (lens === 'techniques') {
    maxGroups = isPhone ? (outerRingR >= 132 ? 6 : 0) : isCompact ? 6 : 8;
  } else if (selectedGroupId) {
    maxGroups = 1;
  }

  let pickedGroups = eligibleGroups.slice(0, maxGroups);
  if (selectedGroupId && !pickedGroups.some((p) => p.group.id === selectedGroupId)) {
    const sel = eligibleGroups.find((p) => p.group.id === selectedGroupId);
    if (sel) {
      pickedGroups = pickedGroups.length > 0 ? [...pickedGroups.slice(0, Math.max(0, maxGroups - 1)), sel] : [sel];
    }
  }

  const maxScore = Math.max(1, ...pickedGroups.map((p) => p.totalScore));
  const groupNodes: ThreatGroupNodeLayout[] = pickedGroups.map((item, idx) => {
    // Offset slightly from 12 o'clock so group nodes interleave visually with the tactic ring
    const angle = ((idx + 0.5) / Math.max(1, pickedGroups.length)) * fullCircle;
    const [x, y] = polarToXY(angle, groupRingR);
    const radius =
      (isPhone ? 4.4 : 5.4) + Math.sqrt(item.totalScore / maxScore) * (isPhone ? 1.8 : isCompact ? 2.4 : 3.2);
    const sinA = Math.sin(angle);
    const cosA = Math.cos(angle);
    const labelOffset = radius + (lens === 'groups' ? 8 : 6);
    const [labelX, labelYRaw] = polarToXY(angle, groupRingR - (cosA < -0.5 ? -labelOffset : labelOffset));
    const labelY = labelYRaw + (cosA > 0.65 ? 10 : cosA < -0.65 ? -1 : 3.5);
    const labelAnchor: 'start' | 'middle' | 'end' =
      Math.abs(sinA) < 0.28 ? 'middle' : sinA >= 0 ? 'end' : 'start';
    const rawName = item.group.name;
    const shortLabel =
      rawName.length > (isCompact ? 9 : 12) ? `${rawName.slice(0, isCompact ? 8 : 11)}…` : rawName;

    return {
      group: item.group,
      angle,
      x,
      y,
      radius,
      officialTechIds: item.officialTechIds,
      inferredTechIds: item.inferredTechIds,
      inferredViaByTech: item.inferredViaByTech,
      officialCount: item.officialCount,
      inferredCount: item.inferredCount,
      shortLabel,
      labelX,
      labelY,
      labelAnchor,
    };
  });

  return {
    width: safeW,
    height: safeH,
    cx,
    cy,
    outerRingR,
    outerRingThickness,
    barOuterR,
    barInnerMinR,
    tacticNodeR,
    groupRingR,
    reticleR,
    coreGuideR,
    isCompact,
    isPhone,
    sectors,
    techniqueBars,
    groupNodes,
    bundledLinks,
    lensEntityCounts,
  };
}
