import { Download, RefreshCw, RotateCcw, Upload, X } from 'lucide-react';
import { useRef, useState } from 'react';
import type { AttackMapDataset } from '../types/attackMap.ts';

interface AboutDataDrawerProps {
  open: boolean;
  dataset: AttackMapDataset;
  isSyncing: boolean;
  syncError: string | null;
  particlesEnabled: boolean;
  prefersReducedMotion: boolean;
  onToggleParticles: () => void;
  onClose: () => void;
  onSyncLive: () => void;
  onUploadFile: (file: File) => Promise<void>;
  onExportJson: () => void;
  onRestoreEmbedded: () => void;
}

export function AboutDataDrawer({
  open,
  dataset,
  isSyncing,
  syncError,
  particlesEnabled,
  prefersReducedMotion,
  onToggleParticles,
  onClose,
  onSyncLive,
  onUploadFile,
  onExportJson,
  onRestoreEmbedded,
}: AboutDataDrawerProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isReading, setIsReading] = useState(false);

  if (!open) return null;

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadError(null);
    setIsReading(true);
    try {
      await onUploadFile(file);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Unable to parse uploaded file.');
    } finally {
      setIsReading(false);
      e.target.value = '';
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-end md:items-stretch md:justify-end"
      style={{ backgroundColor: 'rgba(8, 12, 18, 0.76)', backdropFilter: 'blur(4px)' }}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="About and Data Sources"
    >
      <aside
        className="bp-safe-bottom flex max-h-[82dvh] w-full flex-col border-t md:h-full md:max-h-none md:max-w-[420px] md:border-t-0 md:border-l"
        style={{ backgroundColor: 'var(--bp-surface)', borderColor: 'var(--bp-line)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex justify-center pt-2 md:hidden" aria-hidden="true">
          <div className="h-1 w-10" style={{ backgroundColor: 'var(--bp-line-hover)' }} />
        </div>
        <div className="flex items-start justify-between border-b px-5 py-3.5" style={{ borderColor: 'var(--bp-line)' }}>
          <div>
            <div className="font-mono text-[12px] uppercase tracking-[0.12em]" style={{ color: 'var(--bp-muted)' }}>
              About &amp; Data Sources
            </div>
            <h2 className="mt-1 text-lg font-semibold" style={{ color: 'var(--bp-ink)' }}>
              CyberPent Attack Map
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close about drawer"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center border transition-opacity hover:opacity-75"
            style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="bp-scroll-touch flex-1 space-y-6 overflow-y-auto px-5 py-5 text-[13px] leading-relaxed">
          <p style={{ color: 'var(--bp-muted)' }}>
            A radial drafting instrument for exploring MITRE ATT&amp;CK tactics, sub-technique branches, threat groups, software, mitigations, and enriched CISA KEV / NVD / EPSS / D3FEND vulnerability context.
          </p>

          {/* Active Dataset Summary */}
          <div className="border p-4" style={{ borderColor: 'var(--bp-line-soft)', backgroundColor: 'var(--bp-bg)' }}>
            <div className="font-mono text-[12px] uppercase tracking-[0.12em]" style={{ color: 'var(--bp-muted)' }}>
              Active Dataset
            </div>
            <div className="mt-1 font-medium" style={{ color: 'var(--bp-ink)' }}>
              {dataset.meta.title}
            </div>
            <div className="mt-1 font-mono text-[12px] tabular-nums" style={{ color: 'var(--bp-muted)' }}>
              {dataset.meta.version} · {dataset.meta.sourceState ?? dataset.meta.sourceMode} ·{' '}
              {dataset.meta.releaseDate
                ? `Released ${new Date(dataset.meta.releaseDate).toLocaleDateString()}`
                : new Date(dataset.meta.updatedAt).toLocaleDateString()}
            </div>
            {dataset.meta.officialSiteVersion && (
              <div
                className="mt-1 font-mono text-[12px]"
                style={{ color: dataset.meta.parityVerified ? '#5ad49a' : 'var(--bp-accent)' }}
              >
                {dataset.meta.parityVerified
                  ? `Parity verified with attack.mitre.org (${dataset.meta.officialSiteVersion})`
                  : `attack.mitre.org is at ${dataset.meta.officialSiteVersion} — sync recommended`}
              </div>
            )}
            <div className="mt-3 grid grid-cols-3 gap-3 border-t pt-3 font-mono tabular-nums" style={{ borderColor: 'var(--bp-line-soft)' }}>
              <div>
                <div className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>Tactics</div>
                <div className="text-sm font-semibold" style={{ color: 'var(--bp-ink)' }}>{dataset.tactics.length}</div>
              </div>
              <div>
                <div className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>Techniques</div>
                <div className="text-sm font-semibold" style={{ color: 'var(--bp-ink)' }}>{dataset.techniques.length}</div>
              </div>
              <div>
                <div className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>Groups</div>
                <div className="text-sm font-semibold" style={{ color: 'var(--bp-group)' }}>{dataset.groups.length}</div>
              </div>
              <div>
                <div className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>Software</div>
                <div className="text-sm font-semibold" style={{ color: 'var(--bp-software)' }}>{dataset.software.length}</div>
              </div>
              <div>
                <div className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>Mitigations</div>
                <div className="text-sm font-semibold" style={{ color: 'var(--bp-mitigation)' }}>{dataset.mitigations.length}</div>
              </div>
              <div>
                <div className="text-[12px]" style={{ color: 'var(--bp-muted)' }}>CVEs</div>
                <div className="text-sm font-semibold" style={{ color: 'var(--bp-accent)' }}>{dataset.vulnerabilities.length}</div>
              </div>
            </div>
          </div>

          {/* Actions */}
          <div className="space-y-2.5">
            <div className="font-mono text-[12px] uppercase tracking-[0.12em]" style={{ color: 'var(--bp-muted)' }}>
              Swap or Refresh Data
            </div>

            <button
              type="button"
              disabled={isSyncing}
              onClick={onSyncLive}
              className="flex min-h-[44px] w-full items-center justify-between border px-4 py-2.5 text-xs font-medium transition-opacity hover:opacity-90 disabled:opacity-60"
              style={{ backgroundColor: 'var(--bp-ink)', borderColor: 'var(--bp-ink)', color: 'var(--bp-ink-dark)' }}
            >
              <span>{isSyncing ? 'Syncing MITRE, KEV & EPSS feeds…' : 'Sync Live CVE, KEV & EPSS Feeds'}</span>
              <RefreshCw className={`h-3.5 w-3.5 ${isSyncing ? 'animate-spin' : ''}`} />
            </button>

            <input
              ref={inputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleFileChange}
              className="hidden"
            />
            <button
              type="button"
              disabled={isReading}
              onClick={() => inputRef.current?.click()}
              className="flex min-h-[44px] w-full items-center justify-between border px-4 py-2.5 text-xs font-medium transition-colors hover:border-[var(--bp-line-hover)] hover:bg-[var(--bp-surface-hover)]"
              style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-ink)' }}
            >
              <span>{isReading ? 'Parsing JSON bundle…' : 'Upload STIX 2.1 or Flat Graph JSON'}</span>
              <Upload className="h-3.5 w-3.5" />
            </button>

            <div className="grid grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={onExportJson}
                className="flex min-h-[44px] items-center justify-center gap-1.5 border px-3 py-2 text-xs transition-colors hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
                style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export JSON</span>
              </button>
              <button
                type="button"
                onClick={onRestoreEmbedded}
                className="flex min-h-[44px] items-center justify-center gap-1.5 border px-3 py-2 text-xs transition-colors hover:border-[var(--bp-line-hover)] hover:text-[var(--bp-ink)]"
                style={{ borderColor: 'var(--bp-line)', color: 'var(--bp-muted)' }}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Reset Built-in</span>
              </button>
            </div>

            {(syncError || uploadError) && (
              <div
                className="border px-3 py-2 font-mono text-[12px]"
                style={{ borderColor: 'var(--bp-accent)', color: 'var(--bp-accent)' }}
              >
                {uploadError || syncError}
              </div>
            )}
          </div>

          {/* Display Settings */}
          <div className="border-t pt-4" style={{ borderColor: 'var(--bp-line-soft)' }}>
            <div
              className="mb-3 font-mono text-[12px] uppercase tracking-[0.12em]"
              style={{ color: 'var(--bp-muted)' }}
            >
              Display Settings
            </div>
            <div
              className="flex items-start justify-between gap-4 border p-3.5"
              style={{ borderColor: 'var(--bp-line-soft)', backgroundColor: 'var(--bp-bg)' }}
            >
              <div className="min-w-0">
                <div className="text-xs font-medium" style={{ color: 'var(--bp-ink)' }}>
                  Particle flow animation
                </div>
                <p className="mt-1 text-[12px] leading-snug" style={{ color: 'var(--bp-muted)' }}>
                  Show steady data points flowing along branching arcs and active kill-chain chords.
                </p>
                {prefersReducedMotion && (
                  <p className="mt-1.5 font-mono text-[12px]" style={{ color: 'var(--bp-accent)' }}>
                    OS reduced motion detected — defaulted off.
                  </p>
                )}
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={particlesEnabled}
                aria-label="Toggle particle flow animation"
                onClick={onToggleParticles}
                className="inline-flex h-11 w-11 shrink-0 items-center justify-end focus:outline-none focus-visible:ring-1"
              >
                <span
                  className="relative inline-flex h-5 w-10 items-center rounded-full border transition-colors"
                  style={{
                    backgroundColor: particlesEnabled ? 'var(--bp-accent-soft)' : 'transparent',
                    borderColor: particlesEnabled ? 'var(--bp-accent)' : 'var(--bp-line)',
                  }}
                >
                  <span
                    aria-hidden="true"
                    className="inline-block h-3.5 w-3.5 rounded-full transition-transform duration-150"
                    style={{
                      backgroundColor: particlesEnabled ? 'var(--bp-accent)' : 'var(--bp-muted)',
                      transform: particlesEnabled ? 'translateX(20px)' : 'translateX(2px)',
                    }}
                  />
                </span>
              </button>
            </div>
          </div>

          <div className="border-t pt-4 font-mono text-[12px] leading-relaxed" style={{ borderColor: 'var(--bp-line-soft)', color: 'var(--bp-muted)' }}>
            Keyboard shortcuts: press <span style={{ color: 'var(--bp-ink)' }}>/</span> to search,{' '}
            <span style={{ color: 'var(--bp-ink)' }}>Esc</span> to close overlays, double-click canvas to reset zoom.
          </div>
        </div>
      </aside>
    </div>
  );
}
