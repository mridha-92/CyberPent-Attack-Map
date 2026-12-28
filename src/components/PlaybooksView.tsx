import { ChevronDown, ChevronRight, ExternalLink, Network, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { CWE_BYPASS_CONTEXT, NODE_GROUP_META, sanitizeExternalUrl } from '../lib/mitreCrosswalk.ts';
import type { GraphEdge, GraphNode } from '../types/graph.ts';

interface PlaybooksViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  allNodes: GraphNode[];
  allEdges: GraphEdge[];
  onInspectNode: (nodeId: string) => void;
  onTraceInGraph: (nodeId: string) => void;
}

interface PlaybookEntry {
  cwe: GraphNode;
  bypassContext: string;
  capecs: GraphNode[];
  techniques: GraphNode[];
  mitigations: GraphNode[];
  d3fend: GraphNode[];
  cves: GraphNode[];
  kevCount: number;
  peakEpss: number;
}

export function PlaybooksView({
  nodes,
  allNodes,
  allEdges,
  onInspectNode,
  onTraceInGraph,
}: PlaybooksViewProps) {
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>('CWE-78');

  const playbooks = useMemo<PlaybookEntry[]>(() => {
    const byId = new Map(allNodes.map((n) => [n.id, n]));
    const activeCveIds = new Set(nodes.filter((n) => n.group === 'cve').map((n) => n.id));
    const fwd = new Map<string, string[]>();
    const rev = new Map<string, string[]>();
    for (const e of allEdges) {
      const f = fwd.get(e.source) ?? [];
      f.push(e.target);
      fwd.set(e.source, f);
      const r = rev.get(e.target) ?? [];
      r.push(e.source);
      rev.set(e.target, r);
    }

    const cweNodes = allNodes.filter((n) => n.group === 'cwe');
    return cweNodes
      .map((cwe) => {
        const capecs = (fwd.get(cwe.id) ?? [])
          .map((id) => byId.get(id))
          .filter((n): n is GraphNode => n?.group === 'capec');

        const techSet = new Map<string, GraphNode>();
        for (const cap of capecs) {
          for (const tid of fwd.get(cap.id) ?? []) {
            const t = byId.get(tid);
            if (t && (t.group === 'technique' || t.group === 'subtechnique')) {
              techSet.set(t.id, t);
            }
          }
        }
        const techniques = Array.from(techSet.values());

        const mitSet = new Map<string, GraphNode>();
        const d3Set = new Map<string, GraphNode>();
        for (const t of techniques) {
          for (const did of fwd.get(t.id) ?? []) {
            const d = byId.get(did);
            if (d?.group === 'mitigation') mitSet.set(d.id, d);
            if (d?.group === 'd3fend') d3Set.set(d.id, d);
          }
        }

        const cves = (rev.get(cwe.id) ?? [])
          .filter((id) => activeCveIds.has(id))
          .map((id) => byId.get(id))
          .filter((n): n is GraphNode => n?.group === 'cve')
          .sort((a, b) => (b.epss ?? 0) - (a.epss ?? 0));

        return {
          cwe,
          bypassContext: cwe.bypassContext ?? CWE_BYPASS_CONTEXT[cwe.id] ?? cwe.description,
          capecs,
          techniques,
          mitigations: Array.from(mitSet.values()),
          d3fend: Array.from(d3Set.values()),
          cves,
          kevCount: cves.filter((c) => c.kev).length,
          peakEpss: Math.max(0, ...cves.map((c) => c.epss ?? 0)),
        };
      })
      .filter((pb) => {
        const q = query.trim().toLowerCase();
        if (!q) return pb.cves.length > 0 || pb.techniques.length > 0;
        const hay = [
          pb.cwe.externalId,
          pb.cwe.label,
          pb.bypassContext,
          ...pb.capecs.map((x) => `${x.externalId} ${x.label}`),
          ...pb.techniques.map((x) => `${x.externalId} ${x.label}`),
          ...pb.mitigations.map((x) => `${x.externalId} ${x.label}`),
          ...pb.d3fend.map((x) => `${x.externalId} ${x.label}`),
          ...pb.cves.map((x) => `${x.externalId} ${x.label}`),
        ]
          .join(' ')
          .toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => b.cves.length - a.cves.length || b.peakEpss - a.peakEpss);
  }, [nodes, allNodes, allEdges, query]);

  return (
    <div className="flex h-full flex-col overflow-hidden" style={{ backgroundColor: 'var(--bg-canvas)' }}>
      {/* Header strip */}
      <div
        className="flex shrink-0 flex-wrap items-center justify-between gap-4 border-b px-5 py-3"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div>
          <h1
            className="text-base font-semibold tracking-tight"
            style={{ fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}
          >
            Weakness &amp; Mitigation Playbooks
          </h1>
          <p className="mt-0.5 text-xs" style={{ color: 'var(--text-muted)' }}>
            Structured bypass patterns, ATT&amp;CK mappings, and D3FEND defenses derived directly from the active MITRE crosswalk.
          </p>
        </div>

        <div className="relative w-full sm:w-72">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
            style={{ color: 'var(--text-muted)' }}
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by CWE, bypass, T1190, D3FEND..."
            className="w-full rounded border py-1.5 pl-8 pr-3 text-xs focus:outline-none focus-visible:ring-1"
            style={{
              backgroundColor: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-primary)',
            }}
          />
        </div>
      </div>

      {/* Playbook list */}
      <div className="flex-1 overflow-y-auto px-5 py-4">
        <div className="mx-auto max-w-[1280px] divide-y border" style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--bg-surface)' }}>
          {playbooks.length === 0 ? (
            <div className="px-6 py-12 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
              No playbooks match &ldquo;{query}&rdquo;. Clear the search input to show all weakness classes.
            </div>
          ) : (
            playbooks.map((pb) => {
              const isOpen = expandedId === pb.cwe.id;
              return (
                <article key={pb.cwe.id} style={{ borderColor: 'var(--border-subtle)' }}>
                  {/* Accordion Row */}
                  <button
                    type="button"
                    onClick={() => setExpandedId(isOpen ? null : pb.cwe.id)}
                    className="flex w-full items-start justify-between gap-4 px-4 py-3.5 text-left transition-colors"
                    style={{ backgroundColor: isOpen ? 'var(--bg-elevated)' : 'transparent' }}
                    onMouseEnter={(e) => {
                      if (!isOpen) e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
                    }}
                    onMouseLeave={(e) => {
                      if (!isOpen) e.currentTarget.style.backgroundColor = 'transparent';
                    }}
                  >
                    <div className="flex min-w-0 items-start gap-2.5">
                      <span className="mt-0.5 shrink-0" style={{ color: 'var(--text-muted)' }}>
                        {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-mono font-semibold" style={{ color: NODE_GROUP_META.cwe.color }}>
                            {pb.cwe.externalId}
                          </span>
                          <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                            {pb.cwe.label}
                          </span>
                        </div>
                        <p className="mt-1 line-clamp-2 text-xs" style={{ color: 'var(--text-muted)' }}>
                          {pb.bypassContext}
                        </p>
                      </div>
                    </div>

                    <div className="shrink-0 text-right font-mono text-[11px] tabular-nums">
                      <div style={{ color: 'var(--text-primary)' }}>
                        {pb.cves.length} CVE{pb.cves.length === 1 ? '' : 's'}
                        {pb.kevCount > 0 && (
                          <span style={{ color: 'var(--threat)' }}> · {pb.kevCount} KEV</span>
                        )}
                      </div>
                      <div className="mt-0.5" style={{ color: pb.peakEpss >= 0.7 ? 'var(--threat)' : 'var(--text-muted)' }}>
                        EPSS {(pb.peakEpss * 100).toFixed(1)}% · {pb.mitigations.length + pb.d3fend.length} controls
                      </div>
                    </div>
                  </button>

                  {/* Expanded Playbook Detail */}
                  {isOpen && (
                    <div
                      className="space-y-4 border-t px-4 py-4 sm:pl-10"
                      style={{ backgroundColor: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-xs" style={{ color: 'var(--text-secondary)' }}>
                          <strong style={{ color: 'var(--text-primary)' }}>Bypass pattern:</strong> {pb.bypassContext}
                        </div>
                        <div className="flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => onTraceInGraph(pb.cwe.id)}
                            className="inline-flex h-7 items-center gap-1.5 whitespace-nowrap shrink-0 rounded border px-2.5 text-[11px] font-medium"
                            style={{
                              backgroundColor: 'var(--bg-surface)',
                              borderColor: 'var(--border-strong)',
                              color: 'var(--text-primary)',
                            }}
                          >
                            <Network className="h-3 w-3" />
                            <span>Trace in Graph</span>
                          </button>
                          <a
                            href={sanitizeExternalUrl(pb.cwe.url)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline"
                            style={{ color: 'var(--accent)' }}
                          >
                            <span>CWE Spec</span>
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                      </div>

                      <div className="grid gap-4 lg:grid-cols-3">
                        {/* Column 1: Affected CVEs */}
                        <div className="border p-3" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}>
                          <div className="mb-2 font-mono text-[10.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                            Mapped Vulnerabilities ({pb.cves.length})
                          </div>
                          {pb.cves.length === 0 ? (
                            <p className="text-xs" style={{ color: 'var(--text-muted)' }}>No CVEs in active filter scope.</p>
                          ) : (
                            <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                              {pb.cves.map((cve) => (
                                <button
                                  key={cve.id}
                                  type="button"
                                  onClick={() => onInspectNode(cve.id)}
                                  className="flex w-full items-center justify-between gap-2 py-1.5 text-left text-xs hover:opacity-80"
                                  style={{ borderColor: 'var(--border-subtle)' }}
                                >
                                  <span className="min-w-0 truncate font-mono text-[11px]" style={{ color: cve.kev ? 'var(--threat)' : 'var(--text-primary)' }}>
                                    {cve.externalId}
                                    {cve.kev ? ' · KEV' : ''}
                                  </span>
                                  <span className="shrink-0 font-mono text-[10.5px] tabular-nums" style={{ color: 'var(--text-muted)' }}>
                                    {typeof cve.epss === 'number' ? `${(cve.epss * 100).toFixed(1)}%` : '—'}
                                  </span>
                                </button>
                              ))}
                            </div>
                          )}
                        </div>

                        {/* Column 2: Attack Patterns & Techniques */}
                        <div className="border p-3" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}>
                          <div className="mb-2 font-mono text-[10.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                            Attack Chain ({pb.capecs.length + pb.techniques.length})
                          </div>
                          <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                            {[...pb.capecs, ...pb.techniques].map((item) => (
                              <button
                                key={item.id}
                                type="button"
                                onClick={() => onInspectNode(item.id)}
                                className="flex w-full items-center justify-between gap-2 py-1.5 text-left text-xs hover:opacity-80"
                                style={{ borderColor: 'var(--border-subtle)' }}
                              >
                                <span className="truncate" style={{ color: 'var(--text-primary)' }}>
                                  {item.label}
                                </span>
                                <span className="shrink-0 font-mono text-[10.5px]" style={{ color: NODE_GROUP_META[item.group].color }}>
                                  {item.externalId}
                                </span>
                              </button>
                            ))}
                          </div>
                        </div>

                        {/* Column 3: Mitigations & D3FEND Countermeasures */}
                        <div className="border p-3" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}>
                          <div className="mb-2 font-mono text-[10.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                            Defensive Controls ({pb.mitigations.length + pb.d3fend.length})
                          </div>
                          <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                            {[...pb.mitigations, ...pb.d3fend].map((def) => (
                              <button
                                key={def.id}
                                type="button"
                                onClick={() => onInspectNode(def.id)}
                                className="flex w-full items-center justify-between gap-2 py-1.5 text-left text-xs hover:opacity-80"
                                style={{ borderColor: 'var(--border-subtle)' }}
                              >
                                <span className="truncate" style={{ color: 'var(--text-primary)' }}>
                                  {def.label}
                                </span>
                                <span className="shrink-0 font-mono text-[10.5px]" style={{ color: NODE_GROUP_META[def.group].color }}>
                                  {def.externalId}
                                </span>
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>
                    </div>
                  )}
                </article>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
