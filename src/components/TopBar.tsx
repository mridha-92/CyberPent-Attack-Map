import { RefreshCw } from 'lucide-react';
import type { ViewMode } from '../types/graph.ts';

interface TopBarProps {
  activeView: ViewMode;
  onChangeView: (view: ViewMode) => void;
  onSync: () => void;
  isSyncing: boolean;
}

const NAV_ITEMS: Array<{ id: ViewMode; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'graph', label: 'Map' },
  { id: 'playbooks', label: 'Playbooks' },
  { id: 'table', label: 'Table' },
  { id: 'pipeline', label: 'Pipeline' },
];

export function TopBar({ activeView, onChangeView, onSync, isSyncing }: TopBarProps) {
  return (
    <header
      className="flex h-12 shrink-0 items-center justify-between gap-8 border-b px-4 lg:px-6"
      style={{
        backgroundColor: 'var(--bg-canvas)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      {/* Zone 1: Single-line wordmark */}
      <button
        type="button"
        onClick={() => onChangeView('overview')}
        className="whitespace-nowrap shrink-0 text-left font-semibold tracking-tight transition-opacity hover:opacity-80 focus:outline-none focus-visible:ring-2"
        style={{
          fontFamily: 'var(--font-display)',
          fontSize: '0.98rem',
          color: 'var(--text-primary)',
        }}
      >
        ATT&amp;CK Graph
      </button>

      {/* Zone 2: Clean typographic navigation links */}
      <nav aria-label="Workspace views" className="flex items-center gap-6 overflow-x-auto">
        {NAV_ITEMS.map((item) => {
          const isActive =
            activeView === item.id || (item.id === 'table' && activeView === 'analytics');
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onChangeView(item.id)}
              className="relative h-12 whitespace-nowrap shrink-0 text-[13px] font-medium transition-colors focus:outline-none focus-visible:underline"
              style={{
                color: isActive ? 'var(--text-primary)' : 'var(--text-muted)',
              }}
            >
              {item.label}
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-[1.5px]"
                  style={{ backgroundColor: 'var(--text-primary)' }}
                />
              )}
            </button>
          );
        })}
      </nav>

      {/* Zone 3: Single primary action */}
      <div className="flex shrink-0 items-center">
        <button
          type="button"
          onClick={onSync}
          disabled={isSyncing}
          className="inline-flex h-7 items-center gap-1.5 whitespace-nowrap shrink-0 border px-3 text-[11px] font-semibold transition-opacity hover:opacity-90 disabled:opacity-60 focus:outline-none focus-visible:ring-2"
          style={{
            backgroundColor: 'var(--cta-bg)',
            borderColor: 'var(--cta-bg)',
            color: 'var(--cta-fg)',
          }}
        >
          <RefreshCw className={`h-3 w-3 ${isSyncing ? 'animate-spin' : ''}`} />
          <span>{isSyncing ? 'Syncing...' : 'Sync Data'}</span>
        </button>
      </div>
    </header>
  );
}
