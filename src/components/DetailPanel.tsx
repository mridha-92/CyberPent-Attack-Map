import { ExternalLink, X } from 'lucide-react';
import { useMemo } from 'react';
import { sanitizeHref } from '../lib/stixAdapter.ts';
import { getTacticColor } from '../lib/tacticColors.ts';
import type {
  AttackMapDataset,
  MapDomain,
  SelectedEntityRef,
} from '../types/attackMap.ts';

interface DetailPanelProps {
  selected: SelectedEntityRef | null;
  dataset: AttackMapDataset;
  domain: MapDomain;
  kevTechIds: Set<string>;
  onSelect: (ref: SelectedEntityRef) => void;
  onOpenKgEvidence?: (externalId: string) => void;
  onClose: () => void;
}

/**
 * Adaptive flat hairline detail panel:
 * - Desktop / Tablet (>= 768px): Right side panel / slide-over drawer
 * - Mobile (< 768px): Bottom sheet
 */
export function DetailPanel({
  selected,
  dataset,
  domain,
  kevTechIds,
  onSelect,
  onOpenKgEvidence,
  onClose,
}: DetailPanelProps) {
  const view = useMemo(() => {
    if (!selected) return null;

    const techById = new Map(dataset.techniques.map((t) => [t.id, t]));
    const tacticById = new Map(dataset.tactics.map((t) => [t.id, t]));
    const groupById = new Map(dataset.groups.map((g) => [g.id, g]));
    const swById = new Map(dataset.software.map((s) => [s.id, s]));
    const mitById = new Map(dataset.mitigations.map((m) => [m.id, m]));

    let title = selected.id;
    let subtitle = selected.kind.toUpperCase();
    let description = '';
    let url = 'https://attack.mitre.org/';
    let metaLine = '';
    let tacticTechniques: Array<{
      id: string;
      name: string;
      subCount: number;
      hasKev: boolean;
    }> = [];
    let sharedTactics: Array<{ id: string; name: string; count: number }> = [];
    let relatedGroups: Array<{ id: string; name: string }> = [];
    let relatedSoftware: Array<{ id: string; name: string }> = [];
    let relatedMitigations: Array<{ id: string; name: string }> = [];
    let relatedCves = dataset.vulnerabilities.filter(() => false);
    let platforms: string[] = [];
    let aliases: string[] = [];

    if (selected.kind === 'tactic') {
      const tac = tacticById.get(selected.id);
      if (!tac) return null;
      title = tac.name;
      subtitle = `${tac.domain.toUpperCase()} TACTIC`;
      description = tac.description;
      url = tac.url;
      metaLine = `${tac.parentTechniqueCount} techniques · ${tac.subTechniqueCount} sub-techniques`;

      tacticTechniques = dataset.techniques
        .filter((t) => t.domains.includes(tac.domain) && !t.parentId && t.tacticIds.includes(tac.id))
        .sort((a, b) => b.subTechniqueCount - a.subTechniqueCount || a.id.localeCompare(b.id))
        .map((t) => ({
          id: t.id,
          name: t.name,
          subCount: t.subTechniqueCount,
          hasKev: kevTechIds.has(t.id),
        }));

      sharedTactics = dataset.sharedTacticLinks
        .filter(
          (l) =>
            l.domain === tac.domain &&
            (l.sourceTacticId === tac.id || l.targetTacticId === tac.id)
        )
        .map((l) => {
          const otherId = l.sourceTacticId === tac.id ? l.targetTacticId : l.sourceTacticId;
          const other = tacticById.get(otherId);
          return { id: otherId, name: other?.name ?? otherId, count: l.weight };
        })
        .sort((a, b) => b.count - a.count);

      const techIdSet = new Set(tacticTechniques.map((t) => t.id));
      relatedCves = dataset.vulnerabilities.filter((v) =>
        v.techniqueIds.some((tid) => techIdSet.has(tid.split('.')[0]))
      );
    } else if (selected.kind === 'technique') {
      const tech = techById.get(selected.id);
      if (!tech) return null;
      title = tech.name;
      subtitle = tech.parentId ? `SUB-TECHNIQUE OF ${tech.parentId}` : 'TECHNIQUE';
      description = tech.description;
      url = tech.url;
      platforms = tech.platforms;
      metaLine = `${tech.domains.map((d) => d.toUpperCase()).join(' · ')} · ${tech.subTechniqueCount} sub-techniques`;

      sharedTactics = tech.tacticIds
        .map((tid) => tacticById.get(tid))
        .filter((t): t is NonNullable<typeof t> => Boolean(t))
        .map((t) => ({ id: t.id, name: t.name, count: t.parentTechniqueCount }));

      tacticTechniques = dataset.techniques
        .filter((t) => t.parentId === tech.id || (tech.parentId && t.id === tech.parentId))
        .map((t) => ({
          id: t.id,
          name: t.name,
          subCount: t.subTechniqueCount,
          hasKev: kevTechIds.has(t.id),
        }));

      relatedMitigations = tech.mitigationIds
        .map((mid) => mitById.get(mid))
        .filter((m): m is NonNullable<typeof m> => Boolean(m))
        .map((m) => ({ id: m.id, name: m.name }));

      relatedGroups = dataset.groups
        .filter((g) => g.techniqueIds.includes(tech.id))
        .map((g) => ({ id: g.id, name: g.name }));

      relatedSoftware = dataset.software
        .filter((s) => s.techniqueIds.includes(tech.id))
        .map((s) => ({ id: s.id, name: s.name }));

      relatedCves = dataset.vulnerabilities.filter(
        (v) => v.techniqueIds.includes(tech.id) || (tech.parentId && v.techniqueIds.includes(tech.parentId))
      );
    } else if (selected.kind === 'group') {
      const grp = groupById.get(selected.id);
      if (!grp) return null;
      title = grp.name;
      subtitle = 'THREAT GROUP';
      description = grp.description;
      url = grp.url;
      aliases = grp.aliases;
      metaLine = `${grp.techniqueIds.length} techniques · ${grp.softwareIds.length} software`;
      tacticTechniques = grp.techniqueIds
        .map((tid) => techById.get(tid))
        .filter((t): t is NonNullable<typeof t> => Boolean(t))
        .slice(0, 40)
        .map((t) => ({
          id: t.id,
          name: t.name,
          subCount: t.subTechniqueCount,
          hasKev: kevTechIds.has(t.id),
        }));
      relatedSoftware = grp.softwareIds
        .map((sid) => swById.get(sid))
        .filter((s): s is NonNullable<typeof s> => Boolean(s))
        .map((s) => ({ id: s.id, name: s.name }));
    } else if (selected.kind === 'software') {
      const sw = swById.get(selected.id);
      if (!sw) return null;
      title = sw.name;
      subtitle = sw.kind === 'malware' ? 'MALWARE' : 'TOOL';
      description = sw.description;
      url = sw.url;
      platforms = sw.platforms;
      metaLine = `${sw.techniqueIds.length} techniques · ${sw.groupIds.length} groups`;
      tacticTechniques = sw.techniqueIds
        .map((tid) => techById.get(tid))
        .filter((t): t is NonNullable<typeof t> => Boolean(t))
        .slice(0, 40)
        .map((t) => ({
          id: t.id,
          name: t.name,
          subCount: t.subTechniqueCount,
          hasKev: kevTechIds.has(t.id),
        }));
      relatedGroups = sw.groupIds
        .map((gid) => groupById.get(gid))
        .filter((g): g is NonNullable<typeof g> => Boolean(g))
        .map((g) => ({ id: g.id, name: g.name }));
    } else if (selected.kind === 'mitigation') {
      const mit = mitById.get(selected.id);
      if (!mit) return null;
      title = mit.name;
      subtitle = 'MITIGATION';
      description = mit.description;
      url = mit.url;
      metaLine = `${mit.techniqueIds.length} mapped techniques`;
      tacticTechniques = mit.techniqueIds
        .map((tid) => techById.get(tid))
        .filter((t): t is NonNullable<typeof t> => Boolean(t))
        .slice(0, 40)
        .map((t) => ({
          id: t.id,
          name: t.name,
          subCount: t.subTechniqueCount,
          hasKev: kevTechIds.has(t.id),
        }));
    } else if (selected.kind === 'cve') {
      const v = dataset.vulnerabilities.find((x) => x.id === selected.id);
      if (!v) return null;
      title = v.title;
      subtitle = v.kev ? 'CISA KEV VULNERABILITY' : 'CVE VULNERABILITY';
      description = v.description;
      url = v.url;
      metaLine = [
        typeof v.cvss === 'number' ? `CVSS ${v.cvss.toFixed(1)}` : null,
        typeof v.epss === 'number' ? `EPSS ${(v.epss * 100).toFixed(1)}%` : null,
      ]
        .filter(Boolean)
        .join(' · ');
      tacticTechniques = v.techniqueIds
        .map((tid) => techById.get(tid))
        .filter((t): t is NonNullable<typeof t> => Boolean(t))
        .map((t) => ({
          id: t.id,
          name: t.name,
          subCount: t.subTechniqueCount,
          hasKev: true,
        }));
    }

    return {
      title,
      subtitle,
      description,
      url,
      metaLine,
      tacticTechniques,
      sharedTactics,
      relatedGroups,
      relatedSoftware,
      relatedMitigations,
      relatedCves,
      platforms,
      aliases,
      domain,
    };
  }, [selected, dataset, domain, kevTechIds]);

  if (!selected || !view) return null;

  return (
    <div
      className="fixed inset-0 z-40 flex items-end md:items-stretch md:justify-end"
      style={{ backgroundColor: 'rgba(11, 15, 22, 0.45)' }}
      onClick={onClose}
    >
      <aside
        aria-label={`${view.title} details`}
        role="dialog"
        aria-modal="false"
        onClick={(e) => e.stopPropagation()}
        className="bp-safe-bottom flex max-h-[82dvh] w-full flex-col border-t md:h-full md:max-h-none md:w-[400px] md:border-t-0 md:border-l"
        style={{
          backgroundColor: 'rgba(11, 15, 22, 0.96)',
          backdropFilter: 'blur(12px)',
          borderColor: 'var(--bp-line)',
        }}
      >
        {/* Drag handle indicator for mobile bottom sheet */}
        <div className="flex justify-center pt-2 md:hidden" aria-hidden="true">
          <div className="h-1 w-10" style={{ backgroundColor: 'var(--bp-line-hover)' }} />
        </div>

        {/* Header */}
        <div
          className="flex items-start justify-between gap-4 border-b px-5 py-4"
          style={{ borderColor: 'var(--bp-line)' }}
        >
          <div className="min-w-0">
            <div className="flex items-center gap-2 font-mono text-[12px]">
              {selected.kind === 'tactic' && (
                <span
                  className="inline-block h-2 w-2 shrink-0"
                  style={{ backgroundColor: getTacticColor(selected.id) }}
                  aria-hidden="true"
                />
              )}
              <span
                style={{
                  color:
                    selected.kind === 'tactic'
                      ? getTacticColor(selected.id)
                      : 'var(--bp-accent)',
                }}
              >
                {selected.id}
              </span>
              <span style={{ color: 'var(--bp-muted)' }}>· {view.subtitle}</span>
            </div>
            <h2
              className="mt-1 text-lg font-semibold leading-snug tracking-tight"
              style={{ color: 'var(--bp-ink)' }}
            >
              {view.title}
            </h2>
            {view.metaLine && (
              <div className="mt-1 font-mono text-[12px] tabular-nums" style={{ color: 'var(--bp-muted)' }}>
                {view.metaLine}
              </div>
            )}
            {onOpenKgEvidence && (
              <button
                type="button"
                onClick={() => onOpenKgEvidence(selected.id)}
                className="mt-2 inline-flex min-h-[44px] items-center border px-3 py-1 font-mono text-[11px] hover:border-[var(--bp-accent)] md:min-h-[36px] md:px-2.5"
                style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-accent)' }}
              >
                Open Evidence &amp; Paths →
              </button>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close detail panel"
            className="cp-transition inline-flex h-11 w-11 shrink-0 items-center justify-center border hover:opacity-75"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="bp-scroll-touch flex-1 space-y-5 overflow-y-auto px-5 py-5 text-[14px] leading-relaxed">
          {view.description && (
            <p style={{ color: 'var(--bp-ink)', opacity: 0.9 }}>{view.description}</p>
          )}

          {view.aliases.length > 0 && (
            <PanelSection title="Aliases">
              <div className="font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
                {view.aliases.join(' · ')}
              </div>
            </PanelSection>
          )}

          {view.platforms.length > 0 && (
            <PanelSection title="Platforms">
              <div className="font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
                {view.platforms.join(' · ')}
              </div>
            </PanelSection>
          )}

          {view.sharedTactics.length > 0 && (
            <PanelSection
              title={
                selected.kind === 'tactic'
                  ? `Linked Tactics (Shared Techniques)`
                  : 'Tactics'
              }
            >
              <div className="divide-y" style={{ borderColor: 'var(--bp-line-soft)' }}>
                {view.sharedTactics.map((st) => (
                  <button
                    key={st.id}
                    type="button"
                    onClick={() => onSelect({ kind: 'tactic', id: st.id })}
                    className="cp-transition flex min-h-[44px] w-full items-center justify-between gap-2 py-2.5 text-left text-[13px] hover:bg-[var(--bp-surface-hover)] md:min-h-0 md:py-2"
                  >
                    <span className="inline-flex min-w-0 items-center gap-2 truncate">
                      <span
                        className="inline-block h-1.5 w-1.5 shrink-0"
                        style={{ backgroundColor: getTacticColor(st.id) }}
                        aria-hidden="true"
                      />
                      <span className="font-mono text-[12px]" style={{ color: getTacticColor(st.id) }}>
                        {st.id}
                      </span>
                      <span className="truncate" style={{ color: 'var(--bp-ink)' }}>{st.name}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[12px] tabular-nums" style={{ color: 'var(--bp-muted)' }}>
                      {st.count}
                    </span>
                  </button>
                ))}
              </div>
            </PanelSection>
          )}

          {view.tacticTechniques.length > 0 && (
            <PanelSection
              title={
                selected.kind === 'technique'
                  ? 'Related Hierarchy'
                  : `Techniques (${view.tacticTechniques.length})`
              }
            >
              <div className="divide-y" style={{ borderColor: 'var(--bp-line-soft)' }}>
                {view.tacticTechniques.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => onSelect({ kind: 'technique', id: t.id })}
                    className="cp-transition flex min-h-[44px] w-full items-center justify-between gap-3 py-2.5 text-left hover:bg-[var(--bp-surface-hover)] md:min-h-0 md:items-baseline md:py-2"
                  >
                    <div className="min-w-0">
                      <span
                        className="mr-2 font-mono text-[12px]"
                        style={{ color: t.hasKev ? 'var(--bp-accent)' : 'var(--bp-muted)' }}
                      >
                        {t.id}
                      </span>
                      <span className="text-[13px]" style={{ color: 'var(--bp-ink)' }}>
                        {t.name}
                      </span>
                    </div>
                    <span className="shrink-0 font-mono text-[12px] tabular-nums" style={{ color: 'var(--bp-muted)' }}>
                      {t.hasKev ? 'KEV · ' : ''}
                      {t.subCount > 0 ? `${t.subCount} sub` : '—'}
                    </span>
                  </button>
                ))}
              </div>
            </PanelSection>
          )}

          {view.relatedGroups.length > 0 && (
            <PanelSection title={`Threat Groups (${view.relatedGroups.length})`}>
              <SimpleLinks
                items={view.relatedGroups}
                idColor="var(--bp-group)"
                onPick={(id) => onSelect({ kind: 'group', id })}
              />
            </PanelSection>
          )}

          {view.relatedSoftware.length > 0 && (
            <PanelSection title={`Software (${view.relatedSoftware.length})`}>
              <SimpleLinks
                items={view.relatedSoftware}
                idColor="var(--bp-software)"
                onPick={(id) => onSelect({ kind: 'software', id })}
              />
            </PanelSection>
          )}

          {view.relatedMitigations.length > 0 && (
            <PanelSection title={`Mitigations (${view.relatedMitigations.length})`}>
              <SimpleLinks
                items={view.relatedMitigations}
                idColor="var(--bp-mitigation)"
                onPick={(id) => onSelect({ kind: 'mitigation', id })}
              />
            </PanelSection>
          )}

          {view.relatedCves.length > 0 && (
            <PanelSection title={`Linked CVEs (${view.relatedCves.length})`}>
              <div className="divide-y" style={{ borderColor: 'var(--bp-line-soft)' }}>
                {view.relatedCves.slice(0, 8).map((v) => (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => onSelect({ kind: 'cve', id: v.id })}
                    className="cp-transition flex min-h-[44px] w-full items-center justify-between gap-2 py-2.5 text-left hover:bg-[var(--bp-surface-hover)] md:min-h-0 md:py-2"
                  >
                    <div className="min-w-0">
                      <div
                        className="font-mono text-[12px]"
                        style={{ color: v.kev ? 'var(--bp-accent)' : 'var(--bp-ink)' }}
                      >
                        {v.id}
                        {v.kev ? ' · KEV' : ''}
                      </div>
                      <div className="truncate text-[12.5px]" style={{ color: 'var(--bp-muted)' }}>
                        {v.title}
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[12px] tabular-nums" style={{ color: 'var(--bp-muted)' }}>
                      {typeof v.epss === 'number' ? `${(v.epss * 100).toFixed(0)}%` : v.cvss?.toFixed(1) ?? '—'}
                    </span>
                  </button>
                ))}
              </div>
            </PanelSection>
          )}
        </div>

        {/* Footer external link */}
        <div className="border-t px-5 py-2.5" style={{ borderColor: 'var(--bp-line)' }}>
          <a
            href={sanitizeHref(view.url)}
            target="_blank"
            rel="noopener noreferrer"
            className="cp-transition inline-flex min-h-[44px] items-center gap-2 font-mono text-[12px] underline underline-offset-4 hover:opacity-80 md:min-h-[36px]"
            style={{ color: 'var(--bp-ink)' }}
          >
            <span>Open on attack.mitre.org</span>
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      </aside>
    </div>
  );
}

function PanelSection({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border-t pt-3.5" style={{ borderColor: 'var(--bp-line-soft)' }}>
      <div
        className="mb-2 font-mono text-[12px] uppercase tracking-[0.08em]"
        style={{ color: 'var(--bp-muted)' }}
      >
        {title}
      </div>
      {children}
    </div>
  );
}

function SimpleLinks({
  items,
  idColor,
  onPick,
}: {
  items: Array<{ id: string; name: string }>;
  idColor: string;
  onPick: (id: string) => void;
}) {
  return (
    <div className="space-y-1">
      {items.slice(0, 18).map((it) => (
        <button
          key={it.id}
          type="button"
          onClick={() => onPick(it.id)}
          className="cp-transition flex min-h-[44px] w-full items-center gap-2 py-2 text-left text-[13px] hover:bg-[var(--bp-surface-hover)] hover:underline md:min-h-0 md:items-baseline md:py-1"
        >
          <span className="shrink-0 font-mono text-[12px]" style={{ color: idColor }}>
            {it.id}
          </span>
          <span className="truncate" style={{ color: 'var(--bp-ink)' }}>
            {it.name}
          </span>
        </button>
      ))}
    </div>
  );
}
