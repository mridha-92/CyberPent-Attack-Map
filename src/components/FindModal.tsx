import { CornerDownLeft, Search, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { AttackMapDataset, EntityKind, MapDomain, SelectedEntityRef } from '../types/attackMap.ts';

interface FindModalProps {
  open: boolean;
  dataset: AttackMapDataset;
  activeDomain: MapDomain;
  kevOnly?: boolean;
  onChangeKevOnly?: (next: boolean) => void;
  onClose: () => void;
  onPick: (ref: SelectedEntityRef, targetDomain?: MapDomain) => void;
}

interface SearchHit {
  kind: EntityKind;
  id: string;
  title: string;
  subtitle: string;
  searchText: string;
  domain?: MapDomain;
  kevCount?: number;
  kevVia?: string;
}

interface KevLinkInfo {
  cveIds: Set<string>;
  directCount: number;
  inheritedFrom?: string;
}

const KIND_LABELS: Record<EntityKind, string> = {
  tactic: 'Tactic',
  technique: 'Technique',
  group: 'Group',
  software: 'Software',
  mitigation: 'Mitigation',
  cve: 'CVE',
};

function kindAccent(kind: EntityKind): string {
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

function fuzzyScore(query: string, id: string, title: string, haystack: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const idL = id.toLowerCase();
  const titleL = title.toLowerCase();
  if (idL === q) return 100;
  if (idL.startsWith(q)) return 90;
  if (titleL.startsWith(q)) return 80;
  if (idL.includes(q)) return 70;
  if (titleL.includes(q)) return 60;
  if (haystack.includes(q)) return 40;

  // Subsequence fuzzy check
  let qi = 0;
  for (let i = 0; i < haystack.length && qi < q.length; i++) {
    if (haystack[i] === q[qi]) qi++;
  }
  return qi === q.length ? 20 : 0;
}

export function FindModal({
  open,
  dataset,
  activeDomain,
  kevOnly: controlledKevOnly,
  onChangeKevOnly,
  onClose,
  onPick,
}: FindModalProps) {
  const [query, setQuery] = useState('');
  const [localKevOnly, setLocalKevOnly] = useState(false);
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const kevOnly = controlledKevOnly ?? localKevOnly;
  const setKevOnly = (next: boolean | ((prev: boolean) => boolean)) => {
    const resolved = typeof next === 'function' ? next(kevOnly) : next;
    if (onChangeKevOnly) onChangeKevOnly(resolved);
    else setLocalKevOnly(resolved);
  };

  useEffect(() => {
    if (open) {
      setQuery('');
      if (controlledKevOnly === undefined) setLocalKevOnly(false);
      setCursor(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open, controlledKevOnly]);

  // Build CISA KEV linkage index (direct CVE->technique links + inherited parent links for sub-techniques)
  const kevLinkMap = useMemo(() => {
    const directMap = new Map<string, Set<string>>();
    for (const v of dataset.vulnerabilities) {
      if (!v.kev) continue;
      for (const tid of v.techniqueIds) {
        let set = directMap.get(tid);
        if (!set) {
          set = new Set<string>();
          directMap.set(tid, set);
        }
        set.add(v.id);
      }
    }

    const resolved = new Map<string, KevLinkInfo>();
    for (const t of dataset.techniques) {
      const direct = directMap.get(t.id);
      const combined = new Set<string>(direct ?? []);
      let inheritedFrom: string | undefined;

      if (t.parentId) {
        const parentSet = directMap.get(t.parentId);
        if (parentSet && parentSet.size > 0) {
          parentSet.forEach((cveId) => combined.add(cveId));
          if (!direct || direct.size === 0) {
            inheritedFrom = t.parentId;
          }
        }
      }

      if (combined.size > 0) {
        resolved.set(t.id, {
          cveIds: combined,
          directCount: direct?.size ?? 0,
          inheritedFrom,
        });
      }
    }

    return resolved;
  }, [dataset.techniques, dataset.vulnerabilities]);

  const index = useMemo<SearchHit[]>(() => {
    const list: SearchHit[] = [];
    dataset.tactics.forEach((t) =>
      list.push({
        kind: 'tactic',
        id: t.id,
        title: t.name,
        subtitle: `${t.domain.toUpperCase()} · ${t.parentTechniqueCount ?? t.techniqueCount ?? t.totalCatalogCount ?? 0} parent · ${t.subTechniqueCount ?? 0} sub`,
        searchText: `${t.id} ${t.name} ${t.description} ${t.domain}`.toLowerCase(),
        domain: t.domain,
      })
    );
    dataset.techniques.forEach((t) => {
      const kevInfo = kevLinkMap.get(t.id);
      const cveTerms = kevInfo ? Array.from(kevInfo.cveIds).join(' ') : '';
      list.push({
        kind: 'technique',
        id: t.id,
        title: t.name,
        subtitle: t.domains.map((d) => d.toUpperCase()).join(' / '),
        searchText: `${t.id} ${t.name} ${t.description} ${t.platforms.join(' ')} ${cveTerms}`.toLowerCase(),
        domain: t.domains.includes(activeDomain) ? activeDomain : t.domains[0],
        kevCount: kevInfo?.cveIds.size ?? 0,
        kevVia: kevInfo?.inheritedFrom,
      });
    });
    dataset.groups.forEach((g) =>
      list.push({
        kind: 'group',
        id: g.id,
        title: g.name,
        subtitle: g.aliases.slice(0, 2).join(', ') || 'Threat Group',
        searchText: `${g.id} ${g.name} ${g.aliases.join(' ')} ${g.description}`.toLowerCase(),
        domain: g.domains.includes(activeDomain) ? activeDomain : g.domains[0],
      })
    );
    dataset.software.forEach((s) =>
      list.push({
        kind: 'software',
        id: s.id,
        title: s.name,
        subtitle: s.kind === 'malware' ? 'Malware' : 'Tool',
        searchText: `${s.id} ${s.name} ${s.kind} ${s.description}`.toLowerCase(),
        domain: s.domains.includes(activeDomain) ? activeDomain : s.domains[0],
      })
    );
    dataset.mitigations.forEach((m) =>
      list.push({
        kind: 'mitigation',
        id: m.id,
        title: m.name,
        subtitle: `${m.techniqueIds.length} mapped`,
        searchText: `${m.id} ${m.name} ${m.description}`.toLowerCase(),
        domain: m.domains.includes(activeDomain) ? activeDomain : m.domains[0],
      })
    );
    dataset.vulnerabilities.forEach((v) =>
      list.push({
        kind: 'cve',
        id: v.id,
        title: v.title,
        subtitle: `${v.kev ? 'KEV · ' : ''}CVSS ${v.cvss?.toFixed(1) ?? '—'}`,
        searchText: `${v.id} ${v.title} ${v.vendor ?? ''} ${v.product ?? ''} ${v.techniqueIds.join(' ')}`.toLowerCase(),
        domain: activeDomain,
      })
    );
    return list;
  }, [dataset, activeDomain, kevLinkMap]);

  const results = useMemo(() => {
    const trimmed = query.trim();

    if (kevOnly) {
      const kevTechs = index.filter((h) => h.kind === 'technique' && (h.kevCount ?? 0) > 0);
      if (!trimmed) {
        return [...kevTechs].sort(
          (a, b) => (b.kevCount ?? 0) - (a.kevCount ?? 0) || a.id.localeCompare(b.id)
        );
      }
      return kevTechs
        .map((hit) => ({ hit, score: fuzzyScore(trimmed, hit.id, hit.title, hit.searchText) }))
        .filter((x) => x.score > 0)
        .sort(
          (a, b) =>
            b.score - a.score ||
            (b.hit.kevCount ?? 0) - (a.hit.kevCount ?? 0) ||
            a.hit.id.localeCompare(b.hit.id)
        )
        .map((x) => x.hit);
    }

    if (!trimmed) {
      // Curated quick-start suggestions (Techniques + Groups + Tactics)
      const featured = ['T1059.001', 'T1190', 'G0016', 'G1017', 'TA0005', 'S0154', 'T1486', 'T1003.001'];
      return featured
        .map((id) => index.find((h) => h.id === id))
        .filter((x): x is SearchHit => Boolean(x));
    }
    return index
      .map((hit) => ({ hit, score: fuzzyScore(trimmed, hit.id, hit.title, hit.searchText) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || a.hit.id.localeCompare(b.hit.id))
      .slice(0, 14)
      .map((x) => x.hit);
  }, [query, index, kevOnly]);

  const kevSummary = useMemo(() => {
    const distinctCves = new Set<string>();
    const targetIds = kevOnly
      ? results.map((r) => r.id)
      : Array.from(kevLinkMap.keys());
    targetIds.forEach((id) => {
      kevLinkMap.get(id)?.cveIds.forEach((cveId) => distinctCves.add(cveId));
    });
    return {
      techCount: kevOnly ? results.length : kevLinkMap.size,
      cveCount: distinctCves.size,
    };
  }, [kevOnly, results, kevLinkMap]);

  useEffect(() => {
    setCursor(0);
  }, [query, kevOnly]);

  if (!open) return null;

  const selectHit = (hit: SearchHit) => {
    onPick({ kind: hit.kind, id: hit.id }, hit.domain);
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[12vh]"
      style={{ backgroundColor: 'rgba(8, 12, 18, 0.82)', backdropFilter: 'blur(6px)' }}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Search MITRE ATT&CK framework"
    >
      <div
        className="w-full max-w-xl overflow-hidden border"
        style={{
          backgroundColor: 'var(--bp-surface)',
          borderColor: 'var(--bp-line)',
        }}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.preventDefault();
            onClose();
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            setCursor((c) => Math.min(results.length - 1, c + 1));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setCursor((c) => Math.max(0, c - 1));
          } else if (e.key === 'Enter' && results[cursor]) {
            e.preventDefault();
            selectHit(results[cursor]);
          }
        }}
      >
        {/* Search Input Row */}
        <div
          className="flex items-center gap-3 border-b px-4 py-3"
          style={{ borderColor: 'var(--bp-line)' }}
        >
          <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--bp-muted)' }} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search ID, technique, group, software, or CVE (e.g. T1059, APT29)…"
            className="w-full bg-transparent text-sm focus:outline-none"
            style={{ color: 'var(--bp-ink)' }}
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="p-1 transition-opacity hover:opacity-80"
            style={{ color: 'var(--bp-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Compact Blueprint Filter Sub-Bar */}
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2"
          style={{
            backgroundColor: 'var(--bp-bg)',
            borderColor: 'var(--bp-line-soft)',
          }}
        >
          <button
            type="button"
            aria-pressed={kevOnly}
            onClick={() => setKevOnly((prev) => !prev)}
            className="inline-flex h-7 items-center gap-1.5 whitespace-nowrap shrink-0 border px-2.5 font-mono text-[12px] font-medium transition-colors focus:outline-none focus-visible:ring-1"
            style={{
              backgroundColor: kevOnly ? 'var(--bp-accent-soft)' : 'transparent',
              borderColor: kevOnly ? 'var(--bp-accent)' : 'var(--bp-line)',
              color: kevOnly ? 'var(--bp-accent-bright)' : 'var(--bp-muted)',
            }}
          >
            <span>CISA KEV Only</span>
          </button>

          <span
            className="font-mono text-[12px] tabular-nums"
            style={{ color: 'var(--bp-muted)' }}
          >
            {kevSummary.techCount} techniques · {kevSummary.cveCount} KEV
          </span>
        </div>

        {/* Results */}
        <div className="max-h-[52vh] overflow-y-auto py-1">
          {results.length === 0 ? (
            <div className="px-4 py-10 text-center font-mono text-xs" style={{ color: 'var(--bp-muted)' }}>
              <div>
                {kevOnly
                  ? `No KEV-linked techniques match “${query}”`
                  : `No matching entities for “${query}”`}
              </div>
              {kevOnly && (
                <button
                  type="button"
                  onClick={() => setKevOnly(false)}
                  className="mt-3 underline underline-offset-4 transition-opacity hover:opacity-80"
                  style={{ color: 'var(--bp-ink)' }}
                >
                  Show all results
                </button>
              )}
            </div>
          ) : (
            results.map((hit, idx) => {
              const active = idx === cursor;
              const showKevBadge = kevOnly && (hit.kevCount ?? 0) > 0;
              return (
                <button
                  key={`${hit.kind}-${hit.id}`}
                  type="button"
                  onMouseEnter={() => setCursor(idx)}
                  onClick={() => selectHit(hit)}
                  className="flex w-full items-center justify-between gap-4 border-b px-4 py-2.5 text-left transition-colors last:border-b-0"
                  style={{
                    backgroundColor: active ? 'var(--bp-surface-elevated)' : 'transparent',
                    borderColor: 'var(--bp-line-soft)',
                  }}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2.5">
                      <span
                        className="shrink-0 font-mono text-[12px] font-medium"
                        style={{ color: active ? kindAccent(hit.kind) : 'var(--bp-muted)' }}
                      >
                        {hit.id}
                      </span>
                      <span className="truncate text-[13px] font-medium" style={{ color: 'var(--bp-ink)' }}>
                        {hit.title}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[12px]" style={{ color: 'var(--bp-muted)' }}>
                      {KIND_LABELS[hit.kind]} · {hit.subtitle}
                      {kevOnly && (
                        <span> · {hit.kevVia ? `via ${hit.kevVia}` : 'direct'}</span>
                      )}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5">
                    {showKevBadge && (
                      <span
                        className="font-mono text-[12px] font-medium tabular-nums"
                        style={{ color: 'var(--bp-accent)' }}
                      >
                        {hit.kevCount} KEV
                      </span>
                    )}
                    {active && (
                      <CornerDownLeft className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--bp-accent)' }} />
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Keyboard hint strip */}
        <div
          className="flex items-center justify-between border-t px-4 py-2 font-mono text-[12px]"
          style={{ borderColor: 'var(--bp-line-soft)', color: 'var(--bp-muted)' }}
        >
          <span>Up/Down to navigate · Enter to focus</span>
          <span>Esc to close</span>
        </div>
      </div>
    </div>
  );
}
