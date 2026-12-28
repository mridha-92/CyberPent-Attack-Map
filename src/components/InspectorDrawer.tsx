import { ArrowDownRight, ArrowUpRight, ExternalLink, Network, Route, X } from 'lucide-react';
import type { MitigationTrace } from '../lib/graphUtils.ts';
import { NODE_GROUP_META, sanitizeExternalUrl } from '../lib/mitreCrosswalk.ts';
import type { GraphEdge, GraphNode } from '../types/graph.ts';

interface InspectorDrawerProps {
  node: GraphNode | null;
  allNodes: GraphNode[];
  allEdges: GraphEdge[];
  trace: MitigationTrace | null;
  isTracing: boolean;
  showOpenInGraph?: boolean;
  onOpenInGraph?: (nodeId: string) => void;
  onToggleTrace: () => void;
  onSelectNode: (nodeId: string) => void;
  onFilterByDefense: (nodeId: string) => void;
  onFilterByTactic: (tacticId: string) => void;
  onClose: () => void;
}

export function InspectorDrawer({
  node,
  allNodes,
  allEdges,
  trace,
  isTracing,
  showOpenInGraph,
  onOpenInGraph,
  onToggleTrace,
  onSelectNode,
  onFilterByDefense,
  onFilterByTactic,
  onClose,
}: InspectorDrawerProps) {
  if (!node) return null;

  const byId = new Map(allNodes.map((n) => [n.id, n]));
  const meta = NODE_GROUP_META[node.group];
  const incoming = allEdges
    .filter((e) => e.target === node.id)
    .map((e) => ({ edge: e, neighbor: byId.get(e.source) }))
    .filter((item): item is { edge: GraphEdge; neighbor: GraphNode } => Boolean(item.neighbor));
  const outgoing = allEdges
    .filter((e) => e.source === node.id)
    .map((e) => ({ edge: e, neighbor: byId.get(e.target) }))
    .filter((item): item is { edge: GraphEdge; neighbor: GraphNode } => Boolean(item.neighbor));

  const safeHref = sanitizeExternalUrl(node.url);
  const canTraceDefense =
    node.group === 'cve' ||
    node.group === 'cwe' ||
    node.group === 'capec' ||
    node.group === 'technique' ||
    node.group === 'subtechnique' ||
    node.group === 'mitigation' ||
    node.group === 'd3fend';

  return (
    <aside
      aria-label="Entity inspector"
      className="flex h-full w-80 shrink-0 flex-col border-l lg:w-96"
      style={{
        backgroundColor: 'var(--bg-surface)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div
        className="flex items-start justify-between gap-3 border-b px-5 py-4"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]" style={{ color: 'var(--text-muted)' }}>
            <span className="font-mono font-medium" style={{ color: meta.color }}>
              {node.externalId}
            </span>
            <span aria-hidden="true">·</span>
            <span>{meta.shortLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="capitalize">{node.domain === 'ics' ? 'ICS' : node.domain}</span>
          </div>
          <h2
            className="mt-1 text-base font-semibold leading-snug"
            style={{ fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}
          >
            {node.label}
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close inspector"
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded transition-colors"
          style={{ color: 'var(--text-muted)' }}
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4">
        {/* Actions */}
        <div className="flex flex-wrap items-center gap-2">
          {showOpenInGraph && onOpenInGraph && (
            <button
              type="button"
              onClick={() => onOpenInGraph(node.id)}
              className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
              style={{
                backgroundColor: 'var(--accent)',
                borderColor: 'var(--accent)',
                color: 'var(--accent-fg)',
              }}
            >
              <Network className="h-3.5 w-3.5" />
              <span>View in Graph</span>
            </button>
          )}
          {canTraceDefense && (
            <button
              type="button"
              onClick={onToggleTrace}
              className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
              style={{
                backgroundColor: isTracing ? 'var(--accent)' : 'var(--bg-elevated)',
                borderColor: isTracing ? 'var(--accent)' : 'var(--border-strong)',
                color: isTracing ? 'var(--accent-fg)' : 'var(--text-primary)',
              }}
            >
              <Route className="h-3.5 w-3.5" />
              <span>{isTracing ? 'Clear Path Trace' : 'Trace Mitigation Path'}</span>
            </button>
          )}
          {(node.group === 'mitigation' || node.group === 'd3fend') && (
            <button
              type="button"
              onClick={() => onFilterByDefense(node.id)}
              className="inline-flex h-8 items-center whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
              style={{
                backgroundColor: 'var(--bg-canvas)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              Scope to Defense
            </button>
          )}
          {node.group === 'tactic' && (
            <button
              type="button"
              onClick={() => onFilterByTactic(node.id)}
              className="inline-flex h-8 items-center whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
              style={{
                backgroundColor: 'var(--bg-canvas)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              Isolate Tactic
            </button>
          )}
          <a
            href={safeHref}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-8 items-center gap-1 whitespace-nowrap shrink-0 rounded-md px-2 text-xs font-medium hover:underline"
            style={{ color: 'var(--accent)' }}
          >
            <span>Reference</span>
            <ExternalLink className="h-3 w-3" />
          </a>
        </div>

        {/* Summary & Bypass Context */}
        <div className="space-y-2.5">
          <p className="text-[13px] leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
            {node.description || meta.description}
          </p>
          {node.bypassContext && (
            <div
              className="border p-2.5 text-xs leading-relaxed"
              style={{
                backgroundColor: 'var(--bg-canvas)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <span className="font-mono text-[10.5px] font-semibold" style={{ color: 'var(--warn)' }}>
                Bypass pattern:{' '}
              </span>
              {node.bypassContext}
            </div>
          )}
        </div>

        {/* Key Facts — Clean horizontal key/value rows */}
        <dl
          className="divide-y border-y text-xs"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          {typeof node.cvss === 'number' && (
            <div className="flex items-center justify-between py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <dt style={{ color: 'var(--text-muted)' }}>CVSS score</dt>
              <dd className="font-mono font-semibold tabular-nums" style={{ color: node.cvss >= 9 ? 'var(--threat)' : 'var(--warn)' }}>
                {node.cvss.toFixed(1)} · {(node.severity ?? 'unknown').toUpperCase()}
              </dd>
            </div>
          )}
          {typeof node.epss === 'number' && (
            <div className="py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <div className="flex items-center justify-between">
                <dt style={{ color: 'var(--text-muted)' }}>EPSS likelihood (30d)</dt>
                <dd
                  className="font-mono font-semibold tabular-nums"
                  style={{ color: node.epss >= 0.7 ? 'var(--threat)' : 'var(--text-primary)' }}
                >
                  {(node.epss * 100).toFixed(1)}%
                  {typeof node.epssPercentile === 'number'
                    ? ` · P${(node.epssPercentile * 100).toFixed(1)}`
                    : ''}
                </dd>
              </div>
              <div
                className="mt-1.5 h-1.5 w-full overflow-hidden rounded-xs"
                style={{ backgroundColor: 'var(--border-subtle)' }}
                aria-hidden="true"
              >
                <div
                  className="h-full"
                  style={{
                    width: `${Math.min(100, Math.round(node.epss * 100))}%`,
                    backgroundColor: node.epss >= 0.7 ? 'var(--threat)' : 'var(--accent)',
                  }}
                />
              </div>
            </div>
          )}
          {node.group === 'cve' && (
            <div className="flex items-center justify-between py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <dt style={{ color: 'var(--text-muted)' }}>Exploitation status</dt>
              <dd style={{ color: node.kev ? 'var(--threat)' : 'var(--text-secondary)' }}>
                {node.kev ? 'Listed in CISA KEV' : 'Not listed in KEV'}
                {node.ransomware ? ' · Ransomware-linked' : ''}
              </dd>
            </div>
          )}
          {(node.vendor || node.product) && (
            <div className="flex items-center justify-between gap-4 py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <dt className="shrink-0" style={{ color: 'var(--text-muted)' }}>Affected product</dt>
              <dd className="truncate text-right" style={{ color: 'var(--text-primary)' }}>
                {[node.vendor, node.product].filter(Boolean).join(' ')}
              </dd>
            </div>
          )}
          {node.dateAdded && (
            <div className="flex items-center justify-between py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <dt style={{ color: 'var(--text-muted)' }}>Date cataloged</dt>
              <dd className="font-mono tabular-nums" style={{ color: 'var(--text-primary)' }}>
                {node.dateAdded}
              </dd>
            </div>
          )}
          {node.tactics && node.tactics.length > 0 && (
            <div className="flex items-start justify-between gap-4 py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <dt className="shrink-0" style={{ color: 'var(--text-muted)' }}>Tactics</dt>
              <dd className="text-right" style={{ color: 'var(--text-primary)' }}>
                {node.tactics.join(' · ')}
              </dd>
            </div>
          )}
          {node.platforms && node.platforms.length > 0 && (
            <div className="flex items-start justify-between gap-4 py-2" style={{ borderColor: 'var(--border-subtle)' }}>
              <dt className="shrink-0" style={{ color: 'var(--text-muted)' }}>Platforms</dt>
              <dd className="text-right" style={{ color: 'var(--text-secondary)' }}>
                {node.platforms.join(', ')}
              </dd>
            </div>
          )}
          <div className="flex items-center justify-between py-2" style={{ borderColor: 'var(--border-subtle)' }}>
            <dt style={{ color: 'var(--text-muted)' }}>Source</dt>
            <dd style={{ color: 'var(--text-secondary)' }}>{node.source}</dd>
          </div>
        </dl>

        {/* Path Trace Summary */}
        {isTracing && trace && (
          <div
            className="border-b pb-4"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <h3 className="text-xs font-semibold" style={{ color: 'var(--text-primary)' }}>
              Mitigation path summary
            </h3>
            <p className="mt-1 text-xs tabular-nums" style={{ color: 'var(--text-muted)' }}>
              {trace.paths.length > 0
                ? `${trace.paths.length} traced route${trace.paths.length === 1 ? '' : 's'} · ${trace.techniqueIds.length} techniques · ${trace.mitigationIds.length} ATT&CK mitigations · ${trace.d3fendIds.length} D3FEND controls`
                : 'Showing immediate neighborhood links for this node.'}
            </p>
            {(trace.mitigationIds.length > 0 || trace.d3fendIds.length > 0) && (
              <div className="mt-3 space-y-1">
                {[...trace.mitigationIds, ...trace.d3fendIds].map((defId) => {
                  const def = byId.get(defId);
                  if (!def) return null;
                  return (
                    <button
                      key={defId}
                      type="button"
                      onClick={() => onSelectNode(defId)}
                      className="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs transition-colors"
                      style={{
                        backgroundColor: 'var(--bg-canvas)',
                        color: 'var(--text-primary)',
                      }}
                    >
                      <span className="truncate">{def.label}</span>
                      <span
                        className="ml-2 shrink-0 font-mono text-[11px]"
                        style={{ color: NODE_GROUP_META[def.group].color }}
                      >
                        {def.externalId}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Upstream Relationships */}
        <div>
          <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold" style={{ color: 'var(--text-secondary)' }}>
            <ArrowDownRight className="h-3.5 w-3.5" style={{ color: 'var(--text-muted)' }} />
            <span>Incoming links ({incoming.length})</span>
          </h3>
          {incoming.length === 0 ? (
            <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
              No upstream nodes in the active filter view.
            </p>
          ) : (
            <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {incoming.map(({ edge, neighbor }) => (
                <button
                  key={edge.id}
                  type="button"
                  onClick={() => onSelectNode(neighbor.id)}
                  className="flex w-full items-start justify-between gap-2 py-2 text-left transition-opacity hover:opacity-80"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs font-medium" style={{ color: 'var(--text-primary)' }}>
                      {neighbor.label}
                    </div>
                    <div className="mt-0.5 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      <span className="font-mono" style={{ color: NODE_GROUP_META[neighbor.group].color }}>
                        {neighbor.externalId}
                      </span>
                      <span aria-hidden="true"> · </span>
                      <span>{edge.label}</span>
                    </div>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Downstream Relationships */}
        <div>
          <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold" style={{ color: 'var(--text-secondary)' }}>
            <ArrowUpRight className="h-3.5 w-3.5" style={{ color: 'var(--text-muted)' }} />
            <span>Outgoing links ({outgoing.length})</span>
          </h3>
          {outgoing.length === 0 ? (
            <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
              No downstream nodes in the active filter view.
            </p>
          ) : (
            <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {outgoing.map(({ edge, neighbor }) => (
                <button
                  key={edge.id}
                  type="button"
                  onClick={() => onSelectNode(neighbor.id)}
                  className="flex w-full items-start justify-between gap-2 py-2 text-left transition-opacity hover:opacity-80"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs font-medium" style={{ color: 'var(--text-primary)' }}>
                      {neighbor.label}
                    </div>
                    <div className="mt-0.5 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      <span className="font-mono" style={{ color: NODE_GROUP_META[neighbor.group].color }}>
                        {neighbor.externalId}
                      </span>
                      <span aria-hidden="true"> · </span>
                      <span>{edge.label}</span>
                    </div>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}
