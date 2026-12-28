import { Check, Copy, Download, ExternalLink, RefreshCw, RotateCcw, Upload } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import {
  parseVulnerabilityCsvToMerge,
  triggerDownload,
  validateAndNormalizeUploadedJson,
} from '../lib/graphUtils.ts';
import { sanitizeExternalUrl } from '../lib/mitreCrosswalk.ts';
import type { AttackGraphData, SyncRequestOptions } from '../types/graph.ts';

interface PipelineViewProps {
  graph: AttackGraphData;
  isSyncing: boolean;
  syncError: string | null;
  onRunSync: (options: SyncRequestOptions) => Promise<void>;
  onReplaceGraph: (next: AttackGraphData) => void;
  onMergeCsv: (nodes: AttackGraphData['nodes'], edges: AttackGraphData['edges'], count: number) => void;
  onResetBundled: () => void;
}

interface PipelineFiles {
  workflowPath: string;
  workflowYaml: string;
  scriptPath: string;
  scriptSource: string;
  outputPath: string;
}

const ALL_MITRE_PORTALS = [
  { name: 'MITRE ATT&CK', desc: 'Enterprise, Mobile, and ICS matrices, techniques, groups, software & mitigations', url: 'https://attack.mitre.org/' },
  { name: 'ATT&CK STIX Data', desc: 'Official STIX 2.1 JSON collections published on GitHub', url: 'https://github.com/mitre-attack/attack-stix-data' },
  { name: 'MITRE CWE', desc: 'Common Weakness Enumeration REST API and definitions', url: 'https://cwe.mitre.org/' },
  { name: 'MITRE CAPEC', desc: 'Common Attack Pattern Enumeration and Classification STIX feed', url: 'https://capec.mitre.org/' },
  { name: 'MITRE D3FEND', desc: 'Defensive countermeasure ontology mapping to ATT&CK techniques', url: 'https://d3fend.mitre.org/' },
  { name: 'CISA KEV Catalog', desc: 'Authoritative JSON feed of known exploited vulnerabilities', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  { name: 'NIST NVD API 2.0', desc: 'CVSS scoring, weakness links, and official CVE descriptions', url: 'https://nvd.nist.gov/developers/vulnerabilities' },
  { name: 'FIRST.org EPSS API', desc: 'Daily 30-day exploitation probability and percentile scoring for CVEs', url: 'https://www.first.org/epss/' },
];

export function PipelineView({
  graph,
  isSyncing,
  syncError,
  onRunSync,
  onReplaceGraph,
  onMergeCsv,
  onResetBundled,
}: PipelineViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [domains, setDomains] = useState<Array<'enterprise' | 'mobile' | 'ics'>>(['enterprise', 'mobile', 'ics']);
  const [maxCves, setMaxCves] = useState(45);
  const [includeCwe, setIncludeCwe] = useState(true);
  const [includeCapec, setIncludeCapec] = useState(true);
  const [includeD3fend, setIncludeD3fend] = useState(true);
  const [includeNvd, setIncludeNvd] = useState(true);
  const [includeEpss, setIncludeEpss] = useState(true);

  const [uploadStatus, setUploadStatus] = useState<{ kind: 'ok' | 'error'; message: string } | null>(null);
  const [codeTab, setCodeTab] = useState<'workflow' | 'script' | 'json'>('workflow');
  const [pipelineFiles, setPipelineFiles] = useState<PipelineFiles | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/pipeline-files')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data) setPipelineFiles(data as PipelineFiles);
      })
      .catch(() => {
        // Ignore if running static build without API server.
      });
    return () => {
      active = false;
    };
  }, []);

  const toggleDomain = (d: 'enterprise' | 'mobile' | 'ics') => {
    setDomains((prev) =>
      prev.includes(d) ? (prev.length > 1 ? prev.filter((x) => x !== d) : prev) : [...prev, d]
    );
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadStatus(null);

    try {
      const text = await file.text();
      if (file.name.toLowerCase().endsWith('.csv')) {
        const result = parseVulnerabilityCsvToMerge(text, graph);
        onMergeCsv(result.nodes, result.edges, result.addedCount);
        setUploadStatus({
          kind: 'ok',
          message: `Merged ${result.addedCount} vulnerability records and ${result.edges.length} mapped edges from ${file.name}.`,
        });
      } else {
        const normalized = validateAndNormalizeUploadedJson(text);
        onReplaceGraph(normalized);
        setUploadStatus({
          kind: 'ok',
          message: `Loaded flat JSON with ${normalized.metadata.nodeCount} nodes and ${normalized.metadata.edgeCount} edges from ${file.name}.`,
        });
      }
    } catch (err) {
      setUploadStatus({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to parse uploaded file.',
      });
    } finally {
      e.target.value = '';
    }
  };

  const jsonPreview = JSON.stringify(
    {
      metadata: graph.metadata,
      nodes: graph.nodes.slice(0, 6),
      edges: graph.edges.slice(0, 6),
    },
    null,
    2
  );

  const activeSnippet =
    codeTab === 'workflow'
      ? pipelineFiles?.workflowYaml || 'Workflow file loaded from .github/workflows/ingest-mitre-graph.yml'
      : codeTab === 'script'
        ? pipelineFiles?.scriptSource || 'Pipeline script loaded from scripts/build-graph.ts'
        : jsonPreview;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked in sandbox.
    }
  };

  return (
    <div className="h-full overflow-y-auto px-6 py-6" style={{ backgroundColor: 'var(--bg-canvas)' }}>
      <div className="mx-auto max-w-[1280px] space-y-8">
        {/* Heading */}
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1
              className="text-xl font-semibold tracking-tight"
              style={{ fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}
            >
              Data Pipeline &amp; Sources
            </h1>
            <p className="mt-1 text-sm" style={{ color: 'var(--text-muted)' }}>
              Ingest live MITRE ATT&amp;CK STIX domains, CWE, CAPEC, D3FEND, CISA KEV, and NVD CVEs into a single flat JSON graph—locally, via server sync, or automatically through GitHub Actions.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onResetBundled}
              className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Restore Snapshot</span>
            </button>
            <button
              type="button"
              onClick={() =>
                triggerDownload(
                  'attack-graph.json',
                  JSON.stringify(graph, null, 2),
                  'application/json'
                )
              }
              className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border px-3 text-xs font-medium transition-colors"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-primary)',
              }}
            >
              <Download className="h-3.5 w-3.5" />
              <span>Download attack-graph.json</span>
            </button>
          </div>
        </div>

        {/* Live Sync + Custom Upload */}
        <div className="grid gap-6 lg:grid-cols-2">
          <section
            className="border p-5"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              Live Server Sync
            </h2>
            <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
              Fetches from allowlisted official HTTPS endpoints on the server and rebuilds the active flat JSON snapshot. Unreachable feeds gracefully fall back to the bundled crosswalk.
            </p>

            <div className="mt-4 space-y-4">
              <div>
                <div className="mb-1.5 text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                  MITRE ATT&amp;CK domains
                </div>
                <div className="flex flex-wrap items-center gap-4 text-xs">
                  {(['enterprise', 'mobile', 'ics'] as const).map((dom) => (
                    <label key={dom} className="flex cursor-pointer items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                      <input
                        type="checkbox"
                        checked={domains.includes(dom)}
                        onChange={() => toggleDomain(dom)}
                        className="h-3.5 w-3.5 accent-blue-600"
                      />
                      <span className="capitalize">{dom === 'ics' ? 'ICS / OT' : dom}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between text-xs">
                  <label htmlFor="sync-max-cves" style={{ color: 'var(--text-secondary)' }}>
                    Max vulnerabilities from KEV/NVD
                  </label>
                  <span className="font-mono tabular-nums" style={{ color: 'var(--text-primary)' }}>
                    {maxCves}
                  </span>
                </div>
                <input
                  id="sync-max-cves"
                  type="range"
                  min={15}
                  max={120}
                  step={5}
                  value={maxCves}
                  onChange={(e) => setMaxCves(Number(e.target.value))}
                  className="w-full accent-blue-600"
                />
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                {[
                  { label: 'MITRE CWE API', checked: includeCwe, toggle: () => setIncludeCwe(!includeCwe) },
                  { label: 'MITRE CAPEC STIX', checked: includeCapec, toggle: () => setIncludeCapec(!includeCapec) },
                  { label: 'MITRE D3FEND', checked: includeD3fend, toggle: () => setIncludeD3fend(!includeD3fend) },
                  { label: 'NIST NVD API 2.0', checked: includeNvd, toggle: () => setIncludeNvd(!includeNvd) },
                  { label: 'FIRST.org EPSS API', checked: includeEpss, toggle: () => setIncludeEpss(!includeEpss) },
                ].map((opt) => (
                  <label key={opt.label} className="flex cursor-pointer items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                    <input
                      type="checkbox"
                      checked={opt.checked}
                      onChange={opt.toggle}
                      className="h-3.5 w-3.5 accent-blue-600"
                    />
                    <span>{opt.label}</span>
                  </label>
                ))}
              </div>

              {syncError && (
                <p className="text-xs" style={{ color: 'var(--danger)' }}>
                  {syncError}
                </p>
              )}

              <button
                type="button"
                disabled={isSyncing}
                onClick={() =>
                  onRunSync({
                    domains,
                    maxCves,
                    includeCwe,
                    includeCapec,
                    includeD3fend,
                    includeNvd,
                    includeEpss,
                  })
                }
                className="inline-flex h-9 items-center gap-2 whitespace-nowrap shrink-0 rounded-md px-4 text-xs font-semibold transition-colors disabled:opacity-60"
                style={{
                  backgroundColor: 'var(--accent)',
                  color: 'var(--accent-fg)',
                }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isSyncing ? 'animate-spin' : ''}`} />
                <span>{isSyncing ? 'Syncing Official Feeds...' : 'Run Live Sync'}</span>
              </button>
            </div>
          </section>

          <section
            className="flex flex-col justify-between border p-5"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <div>
              <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
                Import Custom Flat JSON or CSV
              </h2>
              <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                Upload a GitHub Actions <span className="font-mono">attack-graph.json</span> file containing top-level{' '}
                <span className="font-mono">nodes</span> and <span className="font-mono">edges</span> arrays to replace the workspace, or upload a vulnerability CSV (<span className="font-mono">id, title, cvss, cwe, vendor, product, kev</span>) to merge into the active MITRE ATT&amp;CK graph.
              </p>

              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.csv,application/json,text/csv"
                className="hidden"
                onChange={handleFileChange}
              />

              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-5 flex w-full flex-col items-center justify-center rounded-md border border-dashed px-4 py-8 text-center transition-colors"
                style={{
                  backgroundColor: 'var(--bg-canvas)',
                  borderColor: 'var(--border-strong)',
                  color: 'var(--text-secondary)',
                }}
              >
                <Upload className="h-5 w-5" style={{ color: 'var(--text-muted)' }} />
                <span className="mt-2 text-xs font-medium" style={{ color: 'var(--text-primary)' }}>
                  Choose JSON or CSV file
                </span>
                <span className="mt-0.5 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  Max 5 MB · Validated locally in browser
                </span>
              </button>

              {uploadStatus && (
                <p
                  className="mt-3 text-xs"
                  style={{ color: uploadStatus.kind === 'ok' ? 'var(--ok)' : 'var(--danger)' }}
                >
                  {uploadStatus.message}
                </p>
              )}
            </div>

            <div
              className="mt-5 flex items-center justify-between border-t pt-3 text-xs"
              style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
            >
              <span>Active dataset mode: <strong style={{ color: 'var(--text-primary)' }}>{graph.metadata.pipelineMode}</strong></span>
              <span className="font-mono tabular-nums">
                {graph.metadata.nodeCount} nodes · {graph.metadata.edgeCount} edges
              </span>
            </div>
          </section>
        </div>

        {/* Last Sync Status Table */}
        <section
          className="border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        >
          <div className="border-b px-5 py-3.5" style={{ borderColor: 'var(--border-subtle)' }}>
            <h2 className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              Active Source Feed Status
            </h2>
            <p className="mt-0.5 font-mono text-[11px] tabular-nums" style={{ color: 'var(--text-muted)' }}>
              Last generated: {new Date(graph.metadata.generatedAt).toLocaleString()} · {graph.metadata.attackVersion}
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] border-collapse text-left text-xs">
              <thead
                className="border-b"
                style={{
                  backgroundColor: 'var(--bg-elevated)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-secondary)',
                }}
              >
                <tr>
                  <th className="px-5 py-2.5 font-medium">Source</th>
                  <th className="px-4 py-2.5 font-medium">State</th>
                  <th className="px-4 py-2.5 text-right font-medium">Items</th>
                  <th className="px-4 py-2.5 font-medium">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                {graph.metadata.sources.map((src) => (
                  <tr key={src.id} style={{ borderColor: 'var(--border-subtle)' }}>
                    <td className="px-5 py-2.5 font-medium" style={{ color: 'var(--text-primary)' }}>
                      {src.url ? (
                        <a
                          href={sanitizeExternalUrl(src.url)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 hover:underline"
                        >
                          <span>{src.name}</span>
                          <ExternalLink className="h-3 w-3 opacity-60" />
                        </a>
                      ) : (
                        src.name
                      )}
                    </td>
                    <td
                      className="whitespace-nowrap px-4 py-2.5 capitalize"
                      style={{
                        color:
                          src.status === 'synced'
                            ? 'var(--ok)'
                            : src.status === 'error'
                              ? 'var(--danger)'
                              : 'var(--text-secondary)',
                      }}
                    >
                      {src.status}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono tabular-nums" style={{ color: 'var(--text-primary)' }}>
                      {src.itemCount}
                    </td>
                    <td className="px-4 py-2.5" style={{ color: 'var(--text-muted)' }}>
                      {src.message ?? 'Ready'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* GitHub Actions Workflow & Code Viewer */}
        <section
          className="border"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        >
          <div
            className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3"
            style={{ borderColor: 'var(--border-subtle)' }}
          >
            <div className="flex items-center gap-5">
              {[
                { id: 'workflow' as const, label: 'GitHub Actions Workflow' },
                { id: 'script' as const, label: 'Ingestion Script' },
                { id: 'json' as const, label: 'Flat JSON Sample' },
              ].map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setCodeTab(t.id)}
                  className="whitespace-nowrap shrink-0 text-xs font-medium transition-colors"
                  style={{
                    color: codeTab === t.id ? 'var(--accent)' : 'var(--text-muted)',
                  }}
                >
                  {t.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex h-7 items-center gap-1.5 whitespace-nowrap shrink-0 rounded border px-2.5 text-xs font-medium transition-colors"
              style={{
                backgroundColor: 'var(--bg-canvas)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              {copied ? <Check className="h-3.5 w-3.5" style={{ color: 'var(--ok)' }} /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
          <pre
            className="max-h-96 overflow-auto p-5 font-mono text-[11.5px] leading-relaxed"
            style={{
              backgroundColor: 'var(--bg-canvas)',
              color: 'var(--text-secondary)',
            }}
          >
            <code>{activeSnippet}</code>
          </pre>
        </section>

        {/* Official MITRE Ecosystem Links */}
        <section>
          <h2 className="mb-3 text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
            Integrated MITRE &amp; Vulnerability Portals
          </h2>
          <div
            className="grid gap-px border sm:grid-cols-2 lg:grid-cols-3"
            style={{
              backgroundColor: 'var(--border-subtle)',
              borderColor: 'var(--border-subtle)',
            }}
          >
            {ALL_MITRE_PORTALS.map((portal) => (
              <a
                key={portal.name}
                href={portal.url}
                target="_blank"
                rel="noopener noreferrer"
                className="flex flex-col justify-between p-4 transition-colors"
                style={{ backgroundColor: 'var(--bg-surface)' }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.backgroundColor = 'var(--bg-hover)';
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.backgroundColor = 'var(--bg-surface)';
                }}
              >
                <div>
                  <div className="flex items-center justify-between gap-2 text-xs font-semibold" style={{ color: 'var(--text-primary)' }}>
                    <span>{portal.name}</span>
                    <ExternalLink className="h-3.5 w-3.5 shrink-0 opacity-60" />
                  </div>
                  <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                    {portal.desc}
                  </p>
                </div>
              </a>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
