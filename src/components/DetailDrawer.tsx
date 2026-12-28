import { ExternalLink, X } from 'lucide-react';
import { sanitizeHref } from '../lib/stixAdapter.ts';
import type { AttackMapDataset, EntityKind, SelectedEntityRef } from '../types/attackMap.ts';

function kindColor(kind: EntityKind): string {
  switch (kind) {
    case 'group':
      return 'var(--bp-group)';
    case 'software':
      return 'var(--bp-software)';
    case 'mitigation':
      return 'var(--bp-mitigation)';
    default:
      return 'var(--bp-accent)';
  }
}

interface DetailDrawerProps {
  selected: SelectedEntityRef | null;
  dataset: AttackMapDataset;
  onSelect: (ref: SelectedEntityRef) => void;
  onClose: () => void;
}

export function DetailDrawer({ selected, dataset, onSelect, onClose }: DetailDrawerProps) {
  if (!selected) return null;

  const techById = new Map(dataset.techniques.map((t) => [t.id, t]));
  const tacticById = new Map(dataset.tactics.map((t) => [t.id, t]));
  const mitById = new Map(dataset.mitigations.map((m) => [m.id, m]));
  const groupById = new Map(dataset.groups.map((g) => [g.id, g]));
  const swById = new Map(dataset.software.map((s) => [s.id, s]));

  let title = selected.id;
  let kindLabel: string = selected.kind;
  let description = '';
  let url = 'https://attack.mitre.org/';
  let metaLine = '';
  let linkedTactics: Array<{ id: string; name: string }> = [];
  let linkedTechs: Array<{ id: string; name: string }> = [];
  let linkedGroups: Array<{ id: string; name: string }> = [];
  let linkedSoftware: Array<{ id: string; name: string }> = [];
  let linkedMitigations: Array<{ id: string; name: string }> = [];
  let dataSources: string[] = [];
  let platforms: string[] = [];
  let detectionHint: string | undefined;
  let aliases: string[] = [];
  let relatedCves = dataset.vulnerabilities.filter(() => false);
  let cweIds: string[] = [];
  let d3fendControls: string[] = [];

  if (selected.kind === 'tactic') {
    const tac = tacticById.get(selected.id);
    if (!tac) return null;
    title = tac.name;
    kindLabel = `Tactic · ${tac.domain.toUpperCase()}`;
    description = tac.description;
    url = tac.url;
    metaLine = `${tac.totalCatalogCount ?? 0} framework techniques`;
    linkedTechs = dataset.techniques
      .filter((t) => t.tacticIds.includes(tac.id))
      .map((t) => ({ id: t.id, name: t.name }));
    const techSet = new Set(linkedTechs.map((t) => t.id));
    relatedCves = dataset.vulnerabilities.filter((v) => v.techniqueIds.some((tid) => techSet.has(tid)));
  } else if (selected.kind === 'technique') {
    const tech = techById.get(selected.id);
    if (!tech) return null;
    title = tech.name;
    kindLabel = tech.parentId ? `Sub-technique of ${tech.parentId}` : 'Technique';
    description = tech.description;
    url = tech.url;
    platforms = tech.platforms;
    dataSources = tech.dataSources;
    detectionHint = tech.detectionHint;
    metaLine = tech.domains.map((d) => d.toUpperCase()).join(' · ');
    linkedTactics = tech.tacticIds
      .map((tid) => tacticById.get(tid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((t) => ({ id: t.id, name: t.name }));
    linkedTechs = dataset.techniques
      .filter((t) => t.parentId === tech.id || (tech.parentId && t.id === tech.parentId))
      .map((t) => ({ id: t.id, name: t.name }));
    linkedMitigations = tech.mitigationIds
      .map((mid) => mitById.get(mid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((m) => ({ id: m.id, name: m.name }));
    linkedGroups = dataset.groups
      .filter((g) => g.techniqueIds.includes(tech.id))
      .map((g) => ({ id: g.id, name: g.name }));
    linkedSoftware = dataset.software
      .filter((s) => s.techniqueIds.includes(tech.id))
      .map((s) => ({ id: s.id, name: s.name }));
    relatedCves = dataset.vulnerabilities.filter((v) => v.techniqueIds.includes(tech.id));
  } else if (selected.kind === 'group') {
    const g = groupById.get(selected.id);
    if (!g) return null;
    title = g.name;
    kindLabel = 'Threat Group';
    description = g.description;
    url = g.url;
    aliases = g.aliases;
    metaLine = g.origin ?? g.domains.map((d) => d.toUpperCase()).join(' · ');
    linkedTechs = g.techniqueIds
      .map((tid) => techById.get(tid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((t) => ({ id: t.id, name: t.name }));
    linkedSoftware = g.softwareIds
      .map((sid) => swById.get(sid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((s) => ({ id: s.id, name: s.name }));
  } else if (selected.kind === 'software') {
    const s = swById.get(selected.id);
    if (!s) return null;
    title = s.name;
    kindLabel = s.kind === 'malware' ? 'Malware' : 'Tool';
    description = s.description;
    url = s.url;
    platforms = s.platforms;
    metaLine = s.domains.map((d) => d.toUpperCase()).join(' · ');
    linkedTechs = s.techniqueIds
      .map((tid) => techById.get(tid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((t) => ({ id: t.id, name: t.name }));
    linkedGroups = s.groupIds
      .map((gid) => groupById.get(gid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((g) => ({ id: g.id, name: g.name }));
  } else if (selected.kind === 'mitigation') {
    const m = mitById.get(selected.id);
    if (!m) return null;
    title = m.name;
    kindLabel = 'Mitigation';
    description = m.description;
    url = m.url;
    metaLine = `${m.techniqueIds.length} mapped techniques`;
    linkedTechs = m.techniqueIds
      .map((tid) => techById.get(tid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((t) => ({ id: t.id, name: t.name }));
  } else if (selected.kind === 'cve') {
    const v = dataset.vulnerabilities.find((x) => x.id === selected.id);
    if (!v) return null;
    title = v.title;
    kindLabel = v.kev ? 'CISA KEV Vulnerability' : 'Vulnerability (CVE)';
    description = v.description;
    url = v.url;
    metaLine = [
      typeof v.cvss === 'number' ? `CVSS ${v.cvss.toFixed(1)}` : null,
      typeof v.epss === 'number' ? `EPSS ${(v.epss * 100).toFixed(1)}%` : null,
      v.vendor && v.product ? `${v.vendor} ${v.product}` : null,
    ]
      .filter(Boolean)
      .join(' · ');
    cweIds = v.cweIds;
    d3fendControls = v.d3fendControls;
    linkedTechs = v.techniqueIds
      .map((tid) => techById.get(tid))
      .filter((x): x is NonNullable<typeof x> => Boolean(x))
      .map((t) => ({ id: t.id, name: t.name }));
  }

  return (
    <aside
      aria-label="Entity details"
      className="fixed inset-y-0 right-0 z-40 flex w-full max-w-[390px] flex-col border-l"
      style={{
        backgroundColor: 'var(--bp-glass)',
        backdropFilter: 'blur(12px)',
        borderColor: 'var(--bp-line)',
      }}
    >
      {/* Header */}
      <div
        className="flex items-start justify-between gap-4 border-b px-5 py-4"
        style={{ borderColor: 'var(--bp-line)' }}
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2 font-mono text-[11px]">
            <span style={{ color: kindColor(selected.kind) }}>{selected.id}</span>
            <span style={{ color: 'var(--bp-muted)' }}>/ {kindLabel}</span>
          </div>
          <h2
            className="mt-1.5 text-lg font-semibold leading-snug tracking-tight"
            style={{ color: 'var(--bp-ink)' }}
          >
            {title}
          </h2>
          {metaLine && (
            <div className="mt-1 font-mono text-[10.5px]" style={{ color: 'var(--bp-muted)' }}>
              {metaLine}
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close detail drawer"
          className="shrink-0 p-1 transition-opacity hover:opacity-75"
          style={{ color: 'var(--bp-muted)' }}
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5 text-[13px] leading-relaxed">
        <p style={{ color: 'var(--bp-ink)', opacity: 0.9 }}>{description}</p>

        {aliases.length > 0 && (
          <Section title="Known Aliases">
            <div className="font-mono text-[11.5px]" style={{ color: 'var(--bp-muted)' }}>
              {aliases.join(' · ')}
            </div>
          </Section>
        )}

        {platforms.length > 0 && (
          <Section title="Platforms">
            <div className="font-mono text-[11.5px]" style={{ color: 'var(--bp-muted)' }}>
              {platforms.join(' · ')}
            </div>
          </Section>
        )}

        {linkedTactics.length > 0 && (
          <Section title="Tactics">
            <LinkList
              items={linkedTactics}
              onClick={(id) => onSelect({ kind: 'tactic', id })}
            />
          </Section>
        )}

        {linkedTechs.length > 0 && (
          <Section title={selected.kind === 'technique' ? 'Related Hierarchy' : `Techniques (${linkedTechs.length})`}>
            <LinkList
              items={linkedTechs.slice(0, 14)}
              onClick={(id) => onSelect({ kind: 'technique', id })}
            />
          </Section>
        )}

        {linkedMitigations.length > 0 && (
          <Section title={`Mitigations (${linkedMitigations.length})`}>
            <LinkList
              items={linkedMitigations}
              idColor="var(--bp-mitigation)"
              onClick={(id) => onSelect({ kind: 'mitigation', id })}
            />
          </Section>
        )}

        {linkedGroups.length > 0 && (
          <Section title={`Threat Groups (${linkedGroups.length})`}>
            <LinkList
              items={linkedGroups}
              idColor="var(--bp-group)"
              onClick={(id) => onSelect({ kind: 'group', id })}
            />
          </Section>
        )}

        {linkedSoftware.length > 0 && (
          <Section title={`Software & Tooling (${linkedSoftware.length})`}>
            <LinkList
              items={linkedSoftware}
              idColor="var(--bp-software)"
              onClick={(id) => onSelect({ kind: 'software', id })}
            />
          </Section>
        )}

        {dataSources.length > 0 && (
          <Section title="Data Sources">
            <ul className="space-y-1 font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
              {dataSources.map((ds) => (
                <li key={ds}>— {ds}</li>
              ))}
            </ul>
          </Section>
        )}

        {detectionHint && (
          <Section title="Detection Note">
            <p className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>
              {detectionHint}
            </p>
          </Section>
        )}

        {cweIds.length > 0 && (
          <Section title="Mapped Weaknesses (CWE)">
            <div className="font-mono text-[11.5px]" style={{ color: 'var(--bp-muted)' }}>
              {cweIds.join(' · ')}
            </div>
          </Section>
        )}

        {d3fendControls.length > 0 && (
          <Section title="MITRE D3FEND Controls">
            <ul className="space-y-1 font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
              {d3fendControls.map((ctrl) => (
                <li key={ctrl}>— {ctrl}</li>
              ))}
            </ul>
          </Section>
        )}

        {relatedCves.length > 0 && (
          <Section title={`Linked CVEs (${relatedCves.length})`}>
            <div className="divide-y border-y" style={{ borderColor: 'var(--bp-line-soft)' }}>
              {relatedCves.slice(0, 6).map((v) => (
                <button
                  key={v.id}
                  type="button"
                  onClick={() => onSelect({ kind: 'cve', id: v.id })}
                  className="flex w-full items-center justify-between gap-3 py-2 text-left transition-colors hover:opacity-80"
                >
                  <div className="min-w-0">
                    <div className="font-mono text-[11px]" style={{ color: v.kev ? 'var(--bp-accent)' : 'var(--bp-ink)' }}>
                      {v.id} {v.kev ? '· KEV' : ''}
                    </div>
                    <div className="truncate text-[11.5px]" style={{ color: 'var(--bp-muted)' }}>
                      {v.title}
                    </div>
                  </div>
                  <span
                    className="shrink-0 font-mono text-[10.5px] tabular-nums"
                    style={{
                      color:
                        typeof v.cvss === 'number' && v.cvss >= 9.0
                          ? 'var(--bp-critical)'
                          : 'var(--bp-muted)',
                    }}
                  >
                    {typeof v.epss === 'number' ? `${(v.epss * 100).toFixed(0)}%` : v.cvss?.toFixed(1) ?? '—'}
                  </span>
                </button>
              ))}
            </div>
          </Section>
        )}
      </div>

      {/* Footer external link */}
      <div className="border-t px-5 py-3.5" style={{ borderColor: 'var(--bp-line)' }}>
        <a
          href={sanitizeHref(url)}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-2 font-mono text-[11.5px] underline underline-offset-4 transition-colors hover:opacity-80"
          style={{ color: 'var(--bp-ink)' }}
        >
          <span>Open on attack.mitre.org</span>
          <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </div>
    </aside>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border-t pt-3.5" style={{ borderColor: 'var(--bp-line-soft)' }}>
      <div
        className="mb-2 font-mono text-[10px] uppercase tracking-[0.12em]"
        style={{ color: 'var(--bp-muted)' }}
      >
        {title}
      </div>
      {children}
    </div>
  );
}

function LinkList({
  items,
  idColor = 'var(--bp-accent)',
  onClick,
}: {
  items: Array<{ id: string; name: string }>;
  idColor?: string;
  onClick: (id: string) => void;
}) {
  return (
    <div className="space-y-1">
      {items.map((item) => (
        <button
          key={item.id}
          type="button"
          onClick={() => onClick(item.id)}
          className="flex w-full items-baseline gap-2 rounded-sm px-1 py-0.5 text-left text-[12px] transition-colors hover:bg-[var(--bp-surface-hover)] hover:underline"
        >
          <span className="shrink-0 font-mono text-[11px]" style={{ color: idColor }}>
            {item.id}
          </span>
          <span className="truncate" style={{ color: 'var(--bp-ink)' }}>
            {item.name}
          </span>
        </button>
      ))}
    </div>
  );
}
