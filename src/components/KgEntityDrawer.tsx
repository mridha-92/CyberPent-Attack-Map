import { AlertTriangle, ExternalLink, GitBranch, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { ENTITY_TYPE_LABELS, ensureKgDetailShard, sanitizeExternalUrl } from '../lib/kgClient.ts';
import type { KnowledgeGraphQueryEngine } from '../lib/knowledgeGraphQuery.ts';
import type { EntityType, EvidenceMethod } from '../types/knowledgeGraph.ts';
import type { KgConnectionItem, KgEntityDetailResult, NamedPathId } from '../types/kgQuery.ts';

type DrawerTab = 'overview' | 'aliases' | 'connections' | 'evidence' | 'metrics' | 'paths';

interface KgEntityDrawerProps {
  entityId: string | null;
  engine: KnowledgeGraphQueryEngine | null;
  methodFilter: EvidenceMethod[];
  onClose: () => void;
  onSelectEntity: (entityId: string) => void;
  onFocusOnMap: (techniqueExternalId: string) => void;
}

const TABS: Array<{ id: DrawerTab; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'aliases', label: 'Aliases' },
  { id: 'connections', label: 'Links' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'metrics', label: 'Metrics' },
  { id: 'paths', label: 'Paths' },
];

function defaultPathForType(type: EntityType): NamedPathId | null {
  if (type === 'cve') return 'cve-to-mitigation';
  if (type === 'group') return 'group-to-mitigation';
  if (type === 'malware' || type === 'tool') return 'malware-to-detection';
  return null;
}

export function KgEntityDrawer({
  entityId,
  engine,
  methodFilter,
  onClose,
  onSelectEntity,
  onFocusOnMap,
}: KgEntityDrawerProps) {
  const [tab, setTab] = useState<DrawerTab>('overview');
  const [shardReadyVersion, setShardReadyVersion] = useState(0);
  const [loadingShard, setLoadingShard] = useState(false);
  const [connPage, setConnPage] = useState(1);

  useEffect(() => {
    setTab('overview');
    setConnPage(1);
  }, [entityId]);

  // Lazily fetch only the matching entity-type detail shard
  useEffect(() => {
    if (!entityId || !engine) return;
    const row = engine.resolveEntity(entityId);
    if (!row) return;
    let active = true;
    setLoadingShard(true);
    ensureKgDetailShard(row.shard).then(() => {
      if (!active) return;
      setLoadingShard(false);
      setShardReadyVersion((v) => v + 1);
    });
    return () => {
      active = false;
    };
  }, [entityId, engine]);

  const detail: KgEntityDetailResult | null = useMemo(() => {
    if (!entityId || !engine) return null;
    // Reference shardReadyVersion so detail re-evaluates once the lazy shard lands
    void shardReadyVersion;
    return engine.getEntityDetail(entityId, {
      methods: methodFilter.length > 0 ? methodFilter : undefined,
      page: connPage,
      limit: 50,
    });
  }, [entityId, engine, methodFilter, connPage, shardReadyVersion]);

  const relatedTechniques = useMemo(() => {
    if (!entityId || !engine) return [];
    return engine.getRelatedTechniques(entityId, 24);
  }, [entityId, engine]);

  const pathResult = useMemo(() => {
    if (!detail || !engine) return null;
    const pathId = defaultPathForType(detail.entity.type);
    if (!pathId) return null;
    return engine.traceNamedPath(pathId, detail.entity.id, {
      methods: methodFilter.length > 0 ? methodFilter : undefined,
      maxPerStep: 10,
      page: 1,
      limit: 25,
    });
  }, [detail, engine, methodFilter]);

  if (!entityId) return null;

  const allConnections: KgConnectionItem[] = detail
    ? (Object.values(detail.connections_by_type).flat() as KgConnectionItem[])
    : [];
  const allEvidence = allConnections.flatMap((c) =>
    c.evidence.map((ev) => ({ ...ev, peer: c.peer, relType: c.relationship_type }))
  );

  const safePrimaryUrl = detail ? sanitizeExternalUrl(String(detail.attributes.url ?? '')) : null;

  return (
    <aside
      aria-label="Entity evidence drawer"
      className="bp-safe-bottom fixed inset-x-0 bottom-0 z-30 flex max-h-[82dvh] flex-col border-t md:inset-x-auto md:top-14 md:right-0 md:bottom-10 md:max-h-none md:w-[430px] md:border-t-0 md:border-l"
      style={{
        backgroundColor: 'rgba(11, 15, 22, 0.97)',
        borderColor: 'var(--bp-line-hover)',
      }}
    >
      {/* Mobile drag handle indicator */}
      <div className="flex justify-center pt-2 md:hidden" aria-hidden="true">
        <div className="h-1 w-10" style={{ backgroundColor: 'var(--bp-line-hover)' }} />
      </div>

      {/* Header */}
      <div className="flex items-start justify-between gap-3 border-b px-4 py-3" style={{ borderColor: 'var(--bp-line)' }}>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span style={{ color: 'var(--bp-accent)' }}>
              {detail ? (ENTITY_TYPE_LABELS[detail.entity.type] ?? detail.entity.type).toUpperCase() : 'ENTITY'}
            </span>
            {detail?.entity.external_id && (
              <span style={{ color: 'var(--bp-ink)' }}>{detail.entity.external_id}</span>
            )}
            {detail?.entity.status && detail.entity.status !== 'active' && (
              <span
                className="border border-dashed px-1 uppercase"
                style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
              >
                {detail.entity.status}
              </span>
            )}
            {detail?.entity.kev && (
              <span
                className="border px-1 uppercase"
                style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
              >
                CISA KEV
              </span>
            )}
          </div>
          <h2 className="mt-1 text-[16px] font-semibold leading-snug" style={{ color: 'var(--bp-ink)' }}>
            {detail?.entity.name ?? 'Entity not found'}
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close entity drawer"
          className="inline-flex h-11 w-11 shrink-0 items-center justify-center border hover:border-[var(--bp-line-hover)]"
          style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Tabs */}
      <div
        className="bp-scroll-touch flex shrink-0 items-center gap-1 overflow-x-auto border-b px-3 py-1 font-mono text-[11px]"
        role="tablist"
        aria-label="Entity detail sections"
        style={{ borderColor: 'var(--bp-line-soft)' }}
      >
        {TABS.map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(t.id)}
              className="inline-flex min-h-[40px] items-center whitespace-nowrap border px-2.5 py-1"
              style={{
                borderColor: active ? 'var(--bp-accent)' : 'transparent',
                backgroundColor: active ? 'var(--bp-accent-soft)' : 'transparent',
                color: active ? 'var(--bp-accent)' : 'var(--bp-muted)',
              }}
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Body */}
      <div className="bp-scroll-touch min-h-0 flex-1 overflow-y-auto px-4 py-3 text-[13px]" style={{ color: 'var(--bp-ink)' }}>
        {!detail ? (
          <p style={{ color: 'var(--bp-muted)' }}>No public record matched “{entityId}”.</p>
        ) : (
          <>
            {loadingShard && (
              <div className="mb-2 font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                Loading evidence details…
              </div>
            )}

            {tab === 'overview' && (
              <div className="space-y-4">
                {detail.replacements.length > 0 && (
                  <div
                    className="border border-dashed p-2.5 text-[12px]"
                    style={{ borderColor: 'var(--bp-accent)', backgroundColor: 'rgba(255, 179, 71, 0.06)' }}
                  >
                    <div className="font-mono text-[11px] uppercase" style={{ color: 'var(--bp-accent)' }}>
                      Replacement Record
                    </div>
                    <div className="mt-1 flex flex-wrap gap-2">
                      {detail.replacements.map((rep) => (
                        <button
                          key={rep.id}
                          type="button"
                          onClick={() => onSelectEntity(rep.id)}
                          className="underline underline-offset-2"
                          style={{ color: 'var(--bp-ink)' }}
                        >
                          {rep.external_id} — {rep.name}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {typeof detail.attributes.description === 'string' && detail.attributes.description && (
                  <p className="leading-relaxed" style={{ color: 'var(--bp-ink)' }}>
                    {detail.attributes.description}
                  </p>
                )}

                {typeof detail.attributes.required_action === 'string' && detail.attributes.required_action && (
                  <div className="border p-2.5" style={{ borderColor: 'var(--bp-line)' }}>
                    <div className="font-mono text-[11px] uppercase" style={{ color: 'var(--bp-accent)' }}>
                      Required Remediation Action (CISA KEV)
                    </div>
                    <p className="mt-1 text-[12px] leading-snug" style={{ color: 'var(--bp-ink)' }}>
                      {detail.attributes.required_action}
                    </p>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                  <StatBox label="Namespace" value={detail.entity.namespace} />
                  <StatBox label="Connections" value={String(detail.connections_total)} />
                  <StatBox label="Map Tech Hits" value={String(relatedTechniques.length)} />
                  <StatBox
                    label="Reliability"
                    value={detail.entity.methods.length > 0 ? detail.entity.methods.join(', ') : '—'}
                  />
                </div>

                {relatedTechniques.length > 0 && (
                  <div>
                    <div className="mb-1.5 font-mono text-[11px] uppercase" style={{ color: 'var(--bp-muted)' }}>
                      Highlighted Techniques on Map ({relatedTechniques.length})
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {relatedTechniques.slice(0, 12).map((rt) => (
                        <button
                          key={rt.entity_id}
                          type="button"
                          onClick={() => onFocusOnMap(rt.external_id)}
                          className="border px-2 py-0.5 font-mono text-[11px] hover:border-[var(--bp-accent)]"
                          style={{
                            borderColor: 'var(--bp-line)',
                            borderStyle: rt.reliability === 'official' ? 'solid' : 'dashed',
                            color: 'var(--bp-ink)',
                          }}
                          title={`${rt.name} (${rt.hops} hop, ${rt.reliability})`}
                        >
                          {rt.external_id}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {safePrimaryUrl && (
                  <a
                    href={safePrimaryUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 border px-3 py-1.5 font-mono text-[12px] hover:border-[var(--bp-accent)]"
                    style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
                  >
                    <span>Official Source Record</span>
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                )}
              </div>
            )}

            {tab === 'aliases' && (
              <div className="space-y-2">
                {detail.aliases.length === 0 ? (
                  <p style={{ color: 'var(--bp-muted)' }}>No alternate aliases recorded for this entity.</p>
                ) : (
                  detail.aliases.map((al, i) => (
                    <div
                      key={`${al.normalized}-${al.source}-${i}`}
                      className="flex items-center justify-between gap-2 border px-3 py-2"
                      style={{ borderColor: 'var(--bp-line-soft)' }}
                    >
                      <span className="font-medium">{al.alias}</span>
                      <span className="font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                        {al.source}
                      </span>
                    </div>
                  ))
                )}
              </div>
            )}

            {tab === 'connections' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between font-mono text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                  <span>
                    {detail.connections_total} total · page {detail.page}/{Math.max(1, detail.total_pages)}
                  </span>
                  <span className="inline-flex items-center gap-2">
                    <span className="inline-block w-4 border-t border-solid" style={{ borderColor: 'var(--bp-ink)' }} /> Official
                    <span className="inline-block w-4 border-t border-dashed" style={{ borderColor: 'var(--bp-accent)' }} /> Analyst/Inf.
                  </span>
                </div>

                {(Object.entries(detail.connections_by_type) as Array<[EntityType, KgConnectionItem[]]>).map(
                  ([peerType, items]) => (
                    <div key={peerType}>
                      <div className="mb-1 font-mono text-[11px] uppercase" style={{ color: 'var(--bp-muted)' }}>
                        {ENTITY_TYPE_LABELS[peerType] ?? peerType} ({items.length})
                      </div>
                      <div className="space-y-1">
                        {items.map((conn) => (
                          <button
                            key={`${conn.relationship_id}-${conn.direction}`}
                            type="button"
                            onClick={() => onSelectEntity(conn.peer.id)}
                            className="flex w-full items-center justify-between gap-2 border px-2.5 py-1.5 text-left hover:border-[var(--bp-accent)]"
                            style={{
                              borderColor: 'var(--bp-line-soft)',
                              borderStyle: conn.reliability === 'official' ? 'solid' : 'dashed',
                            }}
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-[11px]" style={{ color: 'var(--bp-accent)' }}>
                                  {conn.peer.external_id}
                                </span>
                                <span className="truncate text-[12px]">{conn.peer.name}</span>
                              </div>
                              <div className="font-mono text-[10px]" style={{ color: 'var(--bp-muted)' }}>
                                {conn.direction === 'outgoing' ? '→' : '←'} {conn.relationship_type} · {conn.reliability}
                              </div>
                            </div>
                          </button>
                        ))}
                      </div>
                    </div>
                  )
                )}

                {detail.total_pages > 1 && (
                  <div className="flex items-center justify-between pt-2 font-mono text-[11px]">
                    <button
                      type="button"
                      disabled={connPage <= 1}
                      onClick={() => setConnPage((p) => Math.max(1, p - 1))}
                      className="border px-2 py-1 disabled:opacity-40"
                      style={{ borderColor: 'var(--bp-line)' }}
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={connPage >= detail.total_pages}
                      onClick={() => setConnPage((p) => Math.min(detail.total_pages, p + 1))}
                      className="border px-2 py-1 disabled:opacity-40"
                      style={{ borderColor: 'var(--bp-line)' }}
                    >
                      Next
                    </button>
                  </div>
                )}
              </div>
            )}

            {tab === 'evidence' && (
              <div className="space-y-2.5">
                {allEvidence.length === 0 ? (
                  <p style={{ color: 'var(--bp-muted)' }}>
                    {loadingShard ? 'Loading cited evidence…' : 'No evidence rows match the active filter.'}
                  </p>
                ) : (
                  allEvidence.slice(0, 40).map((ev) => {
                    const url = sanitizeExternalUrl(ev.url);
                    return (
                      <div
                        key={ev.id}
                        className="border p-2.5"
                        style={{
                          borderColor: 'var(--bp-line-soft)',
                          borderStyle: ev.method === 'official' ? 'solid' : 'dashed',
                        }}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                          <span style={{ color: ev.method === 'official' ? 'var(--bp-ink)' : 'var(--bp-accent)' }}>
                            {ev.method.toUpperCase()} · {ev.relType} → {ev.peer.external_id}
                          </span>
                          <span style={{ color: 'var(--bp-muted)' }}>{ev.source_version}</span>
                        </div>
                        <div className="mt-1 text-[12px]" style={{ color: 'var(--bp-ink)' }}>
                          {ev.excerpt || ev.source}
                        </div>
                        <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[10px]" style={{ color: 'var(--bp-muted)' }}>
                          <span className="truncate">{ev.source}</span>
                          {url && (
                            <a
                              href={url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex shrink-0 items-center gap-1 underline underline-offset-2"
                              style={{ color: 'var(--bp-ink)' }}
                            >
                              Cite <ExternalLink className="h-2.5 w-2.5" />
                            </a>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            )}

            {tab === 'metrics' && (
              <div className="space-y-2">
                {detail.metrics.length === 0 ? (
                  <p style={{ color: 'var(--bp-muted)' }}>No metric history recorded for this entity.</p>
                ) : (
                  detail.metrics.map((m) => (
                    <div
                      key={m.id}
                      className="flex items-center justify-between gap-3 border px-3 py-2 font-mono text-[11px]"
                      style={{ borderColor: 'var(--bp-line-soft)' }}
                    >
                      <div>
                        <div style={{ color: 'var(--bp-ink)' }}>{m.metric}</div>
                        <div className="text-[10px]" style={{ color: 'var(--bp-muted)' }}>
                          {m.source} · {m.version}
                        </div>
                      </div>
                      <div className="text-right font-semibold tabular-nums" style={{ color: 'var(--bp-accent)' }}>
                        {typeof m.value === 'number' ? m.value.toFixed(m.metric === 'epss_score' ? 5 : 2) : String(m.value)}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {tab === 'paths' && (
              <div className="space-y-3">
                {!pathResult ? (
                  <p style={{ color: 'var(--bp-muted)' }}>
                    Named multi-hop traces are available for CVEs (→ Technique → Mitigation), Threat Groups (→ Technique → Mitigation),
                    and Malware/Tools (→ Technique → Detection Strategy).
                  </p>
                ) : (
                  <>
                    <div className="flex items-center gap-2 font-mono text-[12px]" style={{ color: 'var(--bp-ink)' }}>
                      <GitBranch className="h-3.5 w-3.5" style={{ color: 'var(--bp-accent)' }} />
                      <span>{pathResult.label}</span>
                      <span className="ml-auto text-[11px]" style={{ color: 'var(--bp-muted)' }}>
                        {pathResult.total} chains
                      </span>
                    </div>

                    {pathResult.disclaimer && (
                      <div
                        className="flex items-start gap-2 border border-dashed p-2 text-[11px]"
                        style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
                      >
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{pathResult.disclaimer}</span>
                      </div>
                    )}

                    {pathResult.paths.length === 0 ? (
                      <p style={{ color: 'var(--bp-muted)' }}>No verified chains matched the current filters.</p>
                    ) : (
                      <div className="space-y-1.5">
                        {pathResult.paths.map((p, i) => (
                          <div
                            key={`${p.route_kind}-${i}`}
                            className="border p-2 font-mono text-[11px]"
                            style={{
                              borderColor: 'var(--bp-line-soft)',
                              borderStyle: p.reliability === 'official' ? 'solid' : 'dashed',
                            }}
                          >
                            <div className="mb-1 flex items-center justify-between text-[10px]" style={{ color: 'var(--bp-muted)' }}>
                              <span className="uppercase">{p.route_kind}</span>
                              <span>{p.reliability}</span>
                            </div>
                            <div className="flex flex-wrap items-center gap-1">
                              {p.nodes.map((node, ni) => (
                                <span key={`${node.id}-${ni}`} className="inline-flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() => onSelectEntity(node.id)}
                                    className="underline underline-offset-2 hover:text-[var(--bp-accent)]"
                                    style={{ color: 'var(--bp-ink)' }}
                                  >
                                    {node.external_id}
                                  </button>
                                  {ni < p.nodes.length - 1 && <span style={{ color: 'var(--bp-muted)' }}>→</span>}
                                </span>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </aside>
  );
}

function StatBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="border px-2.5 py-2" style={{ borderColor: 'var(--bp-line-soft)' }}>
      <div className="text-[10px] uppercase" style={{ color: 'var(--bp-muted)' }}>
        {label}
      </div>
      <div className="mt-0.5 truncate" style={{ color: 'var(--bp-ink)' }}>
        {value}
      </div>
    </div>
  );
}
