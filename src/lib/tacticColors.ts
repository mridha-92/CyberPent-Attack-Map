import type { AttackTactic } from '../types/attackMap.ts';

export type TacticPhaseId = 'prep' | 'entry' | 'evasion' | 'pivot' | 'impact';

export interface TacticColorMeta {
  hex: string;
  phase: TacticPhaseId;
  phaseLabel: string;
}

/**
 * Architectural 5-phase palette tuned for matte dark slate (#0d121a).
 * Every hue is muted/desaturated yet maintains >= 5.5:1 WCAG contrast for text & strokes.
 */
export const TACTIC_PHASES: Array<{ id: TacticPhaseId; label: string; swatch: string }> = [
  { id: 'prep', label: 'Prep', swatch: '#86a7c8' },
  { id: 'entry', label: 'Entry', swatch: '#6eb8a8' },
  { id: 'evasion', label: 'Evasion', swatch: '#9b95cc' },
  { id: 'pivot', label: 'Pivot', swatch: '#c4986a' },
  { id: 'impact', label: 'Impact', swatch: '#d47474' },
];

const FALLBACK_COLOR: TacticColorMeta = {
  hex: '#9aa7b8',
  phase: 'prep',
  phaseLabel: 'Prep',
};

/**
 * Direct mapping by official MITRE ATT&CK tactic external ID across Enterprise, Mobile, and ICS.
 */
const TACTIC_COLOR_BY_ID: Record<string, TacticColorMeta> = {
  // Phase 1: Preparation (muted steel / slate blue)
  TA0043: { hex: '#86a7c8', phase: 'prep', phaseLabel: 'Prep' }, // Reconnaissance
  TA0042: { hex: '#759ec4', phase: 'prep', phaseLabel: 'Prep' }, // Resource Development

  // Phase 2: Entry & Foothold (muted seafoam / sage / olive)
  TA0001: { hex: '#6eb8a8', phase: 'entry', phaseLabel: 'Entry' }, // Enterprise Initial Access
  TA0027: { hex: '#6eb8a8', phase: 'entry', phaseLabel: 'Entry' }, // Mobile Initial Access
  TA0108: { hex: '#6eb8a8', phase: 'entry', phaseLabel: 'Entry' }, // ICS Initial Access

  TA0002: { hex: '#7ec296', phase: 'entry', phaseLabel: 'Entry' }, // Enterprise Execution
  TA0041: { hex: '#7ec296', phase: 'entry', phaseLabel: 'Entry' }, // Mobile Execution
  TA0104: { hex: '#7ec296', phase: 'entry', phaseLabel: 'Entry' }, // ICS Execution

  TA0003: { hex: '#94bf84', phase: 'entry', phaseLabel: 'Entry' }, // Enterprise Persistence
  TA0028: { hex: '#94bf84', phase: 'entry', phaseLabel: 'Entry' }, // Mobile Persistence
  TA0110: { hex: '#94bf84', phase: 'entry', phaseLabel: 'Entry' }, // ICS Persistence

  TA0004: { hex: '#acb879', phase: 'entry', phaseLabel: 'Entry' }, // Enterprise Privilege Escalation
  TA0029: { hex: '#acb879', phase: 'entry', phaseLabel: 'Entry' }, // Mobile Privilege Escalation
  TA0111: { hex: '#acb879', phase: 'entry', phaseLabel: 'Entry' }, // ICS Privilege Escalation

  // Phase 3: Evasion & Credential Access (muted periwinkle / plum / ochre)
  TA0005: { hex: '#9b95cc', phase: 'evasion', phaseLabel: 'Evasion' }, // Enterprise Stealth (Defense Evasion)
  TA0030: { hex: '#9b95cc', phase: 'evasion', phaseLabel: 'Evasion' }, // Mobile Defense Evasion
  TA0103: { hex: '#9b95cc', phase: 'evasion', phaseLabel: 'Evasion' }, // ICS Evasion
  TA0112: { hex: '#b58cc2', phase: 'evasion', phaseLabel: 'Evasion' }, // Enterprise Defense Impairment

  TA0006: { hex: '#c9a86b', phase: 'evasion', phaseLabel: 'Evasion' }, // Enterprise Credential Access
  TA0031: { hex: '#c9a86b', phase: 'evasion', phaseLabel: 'Evasion' }, // Mobile Credential Access

  // Phase 4: Discovery, Lateral Movement & Collection (mineral cyan / sand / limestone)
  TA0007: { hex: '#82b4c2', phase: 'pivot', phaseLabel: 'Pivot' }, // Enterprise Discovery
  TA0032: { hex: '#82b4c2', phase: 'pivot', phaseLabel: 'Pivot' }, // Mobile Discovery
  TA0102: { hex: '#82b4c2', phase: 'pivot', phaseLabel: 'Pivot' }, // ICS Discovery

  TA0008: { hex: '#c4986a', phase: 'pivot', phaseLabel: 'Pivot' }, // Enterprise Lateral Movement
  TA0033: { hex: '#c4986a', phase: 'pivot', phaseLabel: 'Pivot' }, // Mobile Lateral Movement
  TA0109: { hex: '#c4986a', phase: 'pivot', phaseLabel: 'Pivot' }, // ICS Lateral Movement

  TA0009: { hex: '#b89c82', phase: 'pivot', phaseLabel: 'Pivot' }, // Enterprise Collection
  TA0035: { hex: '#b89c82', phase: 'pivot', phaseLabel: 'Pivot' }, // Mobile Collection
  TA0100: { hex: '#b89c82', phase: 'pivot', phaseLabel: 'Pivot' }, // ICS Collection

  // Phase 5: Control, Exfiltration & Impact (muted terracotta / rose / rust)
  TA0011: { hex: '#cc8f7c', phase: 'impact', phaseLabel: 'Impact' }, // Enterprise C2
  TA0037: { hex: '#cc8f7c', phase: 'impact', phaseLabel: 'Impact' }, // Mobile C2
  TA0101: { hex: '#cc8f7c', phase: 'impact', phaseLabel: 'Impact' }, // ICS C2

  TA0010: { hex: '#cf8080', phase: 'impact', phaseLabel: 'Impact' }, // Enterprise Exfiltration
  TA0036: { hex: '#cf8080', phase: 'impact', phaseLabel: 'Impact' }, // Mobile Exfiltration

  TA0107: { hex: '#c97b90', phase: 'impact', phaseLabel: 'Impact' }, // ICS Inhibit Response Function
  TA0106: { hex: '#cc8568', phase: 'impact', phaseLabel: 'Impact' }, // ICS Impair Process Control

  TA0040: { hex: '#d47474', phase: 'impact', phaseLabel: 'Impact' }, // Enterprise Impact
  TA0034: { hex: '#d47474', phase: 'impact', phaseLabel: 'Impact' }, // Mobile Impact
  TA0105: { hex: '#d47474', phase: 'impact', phaseLabel: 'Impact' }, // ICS Impact
};

export function getTacticColorMeta(tacticOrId: Pick<AttackTactic, 'id' | 'name'> | string): TacticColorMeta {
  const id = typeof tacticOrId === 'string' ? tacticOrId : tacticOrId.id;
  const direct = TACTIC_COLOR_BY_ID[id.toUpperCase()];
  if (direct) return direct;

  if (typeof tacticOrId !== 'string') {
    const n = tacticOrId.name.toLowerCase();
    if (n.includes('recon') || n.includes('resource')) return TACTIC_COLOR_BY_ID.TA0043;
    if (n.includes('initial') || n.includes('execution') || n.includes('persist') || n.includes('privilege')) {
      return TACTIC_COLOR_BY_ID.TA0001;
    }
    if (n.includes('evasion') || n.includes('stealth') || n.includes('impair') || n.includes('credential')) {
      return TACTIC_COLOR_BY_ID.TA0005;
    }
    if (n.includes('discovery') || n.includes('lateral') || n.includes('collection')) {
      return TACTIC_COLOR_BY_ID.TA0008;
    }
    if (n.includes('command') || n.includes('exfil') || n.includes('impact') || n.includes('inhibit')) {
      return TACTIC_COLOR_BY_ID.TA0040;
    }
  }

  return FALLBACK_COLOR;
}

export function getTacticColor(tacticOrId: Pick<AttackTactic, 'id' | 'name'> | string): string {
  return getTacticColorMeta(tacticOrId).hex;
}
