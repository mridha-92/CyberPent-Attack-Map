import type { AttackDomain, EdgeRelationship, NodeGroup, SeverityBand } from '../types/graph.ts';

export const ALLOWED_SYNC_HOSTS = new Set([
  'attack.mitre.org',
  'raw.githubusercontent.com',
  'www.cisa.gov',
  'services.nvd.nist.gov',
  'cveawg.mitre.org',
  'cwe-api.mitre.org',
  'd3fend.mitre.org',
  'api.first.org',
]);

export const OFFICIAL_ENDPOINTS = {
  enterpriseStix:
    'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
  mobileStix:
    'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json',
  icsStix:
    'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json',
  capecStix:
    'https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json',
  cisaKev:
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  nvdCves:
    'https://services.nvd.nist.gov/rest/json/cves/2.0',
  cweApi:
    'https://cwe-api.mitre.org/api/v1/cwe',
  d3fendApi:
    'https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.json',
  epssApi:
    'https://api.first.org/data/v1/epss',
} as const;

export function isAllowedHttpsUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    return ALLOWED_SYNC_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function sanitizeExternalUrl(rawUrl: string | undefined): string {
  if (!rawUrl) return 'https://attack.mitre.org/';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return 'https://attack.mitre.org/';
  } catch {
    return 'https://attack.mitre.org/';
  }
}

export interface CweCrosswalkEntry {
  cweId: string;
  name: string;
  capecIds: string[];
  techniqueIds: string[];
  d3fendIds: string[];
}

export const CWE_BYPASS_CONTEXT: Record<string, string> = {
  'CWE-78': 'Bypasses shell argument quoting and perimeter command filtering via unescaped metacharacters or environment injection.',
  'CWE-89': 'Bypasses query structure separation and WAF signature rules using encoded SQL fragments or stacked statements.',
  'CWE-287': 'Bypasses identity verification through spoofed tokens, missing nonce validation, or NTLM reflection.',
  'CWE-288': 'Bypasses primary login and SSO controls by invoking exposed alternate HTTP routes, setup wizards, or header overrides.',
  'CWE-502': 'Bypasses application type restrictions by supplying crafted serialized object graphs triggering unintended gadget chains.',
  'CWE-787': 'Bypasses memory bounds checks, stack guards, or parser limits to overwrite adjacent pointers or control structures.',
  'CWE-416': 'Bypasses object lifetime enforcement in kernel drivers or parsers to hijack freed heap slots for privilege escalation.',
  'CWE-22': 'Bypasses web root confinement via relative traversal sequences, double-encoding, or symbolic link resolution.',
  'CWE-94': 'Bypasses template or expression sandboxes via dynamic lookup syntax (e.g., JNDI, SpEL, OGNL) evaluated at runtime.',
  'CWE-918': 'Bypasses internal network boundaries by coercing an internet-facing server into proxying requests to loopback or backend APIs.',
  'CWE-506': 'Bypasses code review and release integrity checks via obfuscated build scripts or compromised maintainer credentials.',
  'CWE-200': 'Bypasses authentication and MFA indirectly by leaking live session cookies, memory buffers, or plaintext credentials.',
};

export const CWE_CROSSWALK: Record<string, CweCrosswalkEntry> = {
  'CWE-78': {
    cweId: 'CWE-78',
    name: 'OS Command Injection',
    capecIds: ['CAPEC-88'],
    techniqueIds: ['T1059', 'T1190', 'T0807'],
    d3fendIds: ['D3-SYSC', 'D3-IV'],
  },
  'CWE-77': {
    cweId: 'CWE-77',
    name: 'Command Injection',
    capecIds: ['CAPEC-88'],
    techniqueIds: ['T1059', 'T1190'],
    d3fendIds: ['D3-IV', 'D3-PSA'],
  },
  'CWE-89': {
    cweId: 'CWE-89',
    name: 'SQL Injection',
    capecIds: ['CAPEC-66'],
    techniqueIds: ['T1190', 'T1505.003'],
    d3fendIds: ['D3-IV', 'D3-DBAC'],
  },
  'CWE-287': {
    cweId: 'CWE-287',
    name: 'Improper Authentication',
    capecIds: ['CAPEC-115'],
    techniqueIds: ['T1190', 'T1078', 'T0886'],
    d3fendIds: ['D3-MFA', 'D3-AL'],
  },
  'CWE-288': {
    cweId: 'CWE-288',
    name: 'Authentication Bypass Using Alternate Path',
    capecIds: ['CAPEC-115'],
    techniqueIds: ['T1190', 'T1133', 'T1078'],
    d3fendIds: ['D3-MFA', 'D3-ITF'],
  },
  'CWE-306': {
    cweId: 'CWE-306',
    name: 'Missing Authentication for Critical Function',
    capecIds: ['CAPEC-114'],
    techniqueIds: ['T1190', 'T1133', 'T0866'],
    d3fendIds: ['D3-MFA', 'D3-NI'],
  },
  'CWE-502': {
    cweId: 'CWE-502',
    name: 'Deserialization of Untrusted Data',
    capecIds: ['CAPEC-586'],
    techniqueIds: ['T1190', 'T1059', 'T1203'],
    d3fendIds: ['D3-EH', 'D3-IV'],
  },
  'CWE-787': {
    cweId: 'CWE-787',
    name: 'Out-of-bounds Write',
    capecIds: ['CAPEC-100'],
    techniqueIds: ['T1190', 'T1203', 'T1404', 'T0866'],
    d3fendIds: ['D3-EH', 'D3-PSA'],
  },
  'CWE-416': {
    cweId: 'CWE-416',
    name: 'Use After Free',
    capecIds: ['CAPEC-123'],
    techniqueIds: ['T1203', 'T1068', 'T1404'],
    d3fendIds: ['D3-EH', 'D3-PSA'],
  },
  'CWE-22': {
    cweId: 'CWE-22',
    name: 'Path Traversal',
    capecIds: ['CAPEC-126'],
    techniqueIds: ['T1190', 'T1083', 'T1005'],
    d3fendIds: ['D3-IV', 'D3-FI'],
  },
  'CWE-94': {
    cweId: 'CWE-94',
    name: 'Improper Control of Generation of Code',
    capecIds: ['CAPEC-242'],
    techniqueIds: ['T1190', 'T1059', 'T1505.003'],
    d3fendIds: ['D3-IV', 'D3-EH'],
  },
  'CWE-918': {
    cweId: 'CWE-918',
    name: 'Server-Side Request Forgery (SSRF)',
    capecIds: ['CAPEC-664'],
    techniqueIds: ['T1190', 'T1090', 'T1046'],
    d3fendIds: ['D3-NI', 'D3-ITF'],
  },
  'CWE-269': {
    cweId: 'CWE-269',
    name: 'Improper Privilege Management',
    capecIds: ['CAPEC-233'],
    techniqueIds: ['T1068', 'T1078', 'T1404'],
    d3fendIds: ['D3-AL', 'D3-LP'],
  },
  'CWE-20': {
    cweId: 'CWE-20',
    name: 'Improper Input Validation',
    capecIds: ['CAPEC-153'],
    techniqueIds: ['T1190', 'T1203'],
    d3fendIds: ['D3-IV', 'D3-ITF'],
  },
  'CWE-798': {
    cweId: 'CWE-798',
    name: 'Use of Hard-coded Credentials',
    capecIds: ['CAPEC-70'],
    techniqueIds: ['T1078', 'T1133', 'T0859'],
    d3fendIds: ['D3-CH', 'D3-MFA'],
  },
  'CWE-119': {
    cweId: 'CWE-119',
    name: 'Improper Restriction of Operations within Memory Buffer',
    capecIds: ['CAPEC-100'],
    techniqueIds: ['T1190', 'T1203', 'T0866'],
    d3fendIds: ['D3-EH', 'D3-PSA'],
  },
  'CWE-611': {
    cweId: 'CWE-611',
    name: 'Improper Restriction of XML External Entity Reference',
    capecIds: ['CAPEC-201'],
    techniqueIds: ['T1190', 'T1005'],
    d3fendIds: ['D3-IV'],
  },
  'CWE-434': {
    cweId: 'CWE-434',
    name: 'Unrestricted Upload of File with Dangerous Type',
    capecIds: ['CAPEC-1'],
    techniqueIds: ['T1190', 'T1505.003'],
    d3fendIds: ['D3-FI', 'D3-ITF'],
  },
  'CWE-506': {
    cweId: 'CWE-506',
    name: 'Embedded Malicious Code',
    capecIds: ['CAPEC-442'],
    techniqueIds: ['T1195.002', 'T1078'],
    d3fendIds: ['D3-SWV', 'D3-FI'],
  },
  'CWE-120': {
    cweId: 'CWE-120',
    name: 'Classic Buffer Overflow',
    capecIds: ['CAPEC-100'],
    techniqueIds: ['T1190', 'T1203', 'T0866'],
    d3fendIds: ['D3-EH', 'D3-PSA'],
  },
  'CWE-862': {
    cweId: 'CWE-862',
    name: 'Missing Authorization',
    capecIds: ['CAPEC-1'],
    techniqueIds: ['T1190', 'T1078', 'T1068'],
    d3fendIds: ['D3-AL', 'D3-LP'],
  },
  'CWE-863': {
    cweId: 'CWE-863',
    name: 'Incorrect Authorization',
    capecIds: ['CAPEC-1'],
    techniqueIds: ['T1068', 'T1078'],
    d3fendIds: ['D3-AL', 'D3-LP'],
  },
  'CWE-200': {
    cweId: 'CWE-200',
    name: 'Exposure of Sensitive Information',
    capecIds: ['CAPEC-118'],
    techniqueIds: ['T1005', 'T1552', 'T1539'],
    d3fendIds: ['D3-CH', 'D3-NI'],
  },
  'CWE-290': {
    cweId: 'CWE-290',
    name: 'Authentication Bypass by Spoofing',
    capecIds: ['CAPEC-151'],
    techniqueIds: ['T1078', 'T1550', 'T0886'],
    d3fendIds: ['D3-MFA', 'D3-CH'],
  },
  'CWE-330': {
    cweId: 'CWE-330',
    name: 'Use of Insufficiently Random Values',
    capecIds: ['CAPEC-112'],
    techniqueIds: ['T1550', 'T1190'],
    d3fendIds: ['D3-CH'],
  },
};

export interface D3fendCatalogEntry {
  id: string;
  name: string;
  tactic: string;
  description: string;
  mitigatesTechniques: string[];
  url: string;
}

export const D3FEND_CATALOG: D3fendCatalogEntry[] = [
  {
    id: 'D3-IV',
    name: 'Input Validation',
    tactic: 'Harden',
    description: 'Validate and sanitize untrusted input parameters, payloads, and file paths prior to interpretation or execution.',
    mitigatesTechniques: ['T1190', 'T1059', 'T1505.003', 'T1083'],
    url: 'https://d3fend.mitre.org/technique/d3f:InputValidation/',
  },
  {
    id: 'D3-EH',
    name: 'Exception Handling & Memory Hardening',
    tactic: 'Harden',
    description: 'Enforce safe deserialization, ASLR, DEP, stack canaries, and bounds checks to neutralize memory corruption and unsafe object loading.',
    mitigatesTechniques: ['T1190', 'T1203', 'T1404', 'T0866'],
    url: 'https://d3fend.mitre.org/technique/d3f:ApplicationHardening/',
  },
  {
    id: 'D3-MFA',
    name: 'Multi-Factor Authentication',
    tactic: 'Harden',
    description: 'Require phishing-resistant multi-factor verification for remote VPN, administrative portals, and privileged engineering workstations.',
    mitigatesTechniques: ['T1078', 'T1133', 'T1550', 'T0886', 'T0859'],
    url: 'https://d3fend.mitre.org/technique/d3f:Multi-factorAuthentication/',
  },
  {
    id: 'D3-NI',
    name: 'Network Isolation & Segmentation',
    tactic: 'Isolate',
    description: 'Segment internet-facing gateways, internal management planes, and OT/ICS control zones with strict egress and lateral filtering.',
    mitigatesTechniques: ['T1190', 'T1090', 'T1046', 'T0886', 'T0866'],
    url: 'https://d3fend.mitre.org/technique/d3f:NetworkIsolation/',
  },
  {
    id: 'D3-ITF',
    name: 'Inbound Traffic Filtering',
    tactic: 'Isolate',
    description: 'Apply WAF inspection, protocol allowlists, and edge reverse-proxy rules to drop malformed or unauthorized exploit requests.',
    mitigatesTechniques: ['T1190', 'T1133', 'T1505.003'],
    url: 'https://d3fend.mitre.org/technique/d3f:InboundTrafficFiltering/',
  },
  {
    id: 'D3-SYSC',
    name: 'System Call Analysis',
    tactic: 'Detect',
    description: 'Monitor process execution trees and unexpected child shell or interpreter invocations spawned by network services.',
    mitigatesTechniques: ['T1059', 'T1068', 'T0807'],
    url: 'https://d3fend.mitre.org/technique/d3f:SystemCallAnalysis/',
  },
  {
    id: 'D3-PSA',
    name: 'Process Segment Execution Prevention',
    tactic: 'Harden',
    description: 'Restrict executable memory allocations and anomalous dynamic code loading inside server and client application processes.',
    mitigatesTechniques: ['T1203', 'T1059', 'T1068', 'T1404'],
    url: 'https://d3fend.mitre.org/technique/d3f:ProcessSegmentExecutionPrevention/',
  },
  {
    id: 'D3-AL',
    name: 'Account Locking & Session Hardening',
    tactic: 'Isolate',
    description: 'Revoke compromised session tokens, enforce short token lifetimes, and restrict administrative identities by context.',
    mitigatesTechniques: ['T1078', 'T1539', 'T1550', 'T1068'],
    url: 'https://d3fend.mitre.org/technique/d3f:AccountLocking/',
  },
  {
    id: 'D3-LP',
    name: 'Least Privilege & Access Mediation',
    tactic: 'Harden',
    description: 'Run internet-facing daemons, middleware, and mobile services under minimal scoped privileges to contain escalation.',
    mitigatesTechniques: ['T1068', 'T1078', 'T1404', 'T1505.003'],
    url: 'https://d3fend.mitre.org/technique/d3f:LocalAccountPermissions/',
  },
  {
    id: 'D3-FI',
    name: 'File Integrity Monitoring',
    tactic: 'Detect',
    description: 'Baseline web roots, firmware images, and system binaries to detect web shells, injected libraries, and unauthorized patches.',
    mitigatesTechniques: ['T1505.003', 'T1195.002', 'T1083'],
    url: 'https://d3fend.mitre.org/technique/d3f:FileIntegrityMonitoring/',
  },
  {
    id: 'D3-SWV',
    name: 'Software Update & Build Verification',
    tactic: 'Harden',
    description: 'Verify cryptographic signatures, reproducible builds, and SBOM provenance across open-source and vendor packages.',
    mitigatesTechniques: ['T1195.002', 'T1190', 'T1203'],
    url: 'https://d3fend.mitre.org/technique/d3f:SoftwareUpdate/',
  },
  {
    id: 'D3-CH',
    name: 'Credential Hardening',
    tactic: 'Harden',
    description: 'Rotate secrets, eliminate hardcoded service passwords, and enforce cryptographic strength for Kerberos and session keys.',
    mitigatesTechniques: ['T1552', 'T1550', 'T1078', 'T0859'],
    url: 'https://d3fend.mitre.org/technique/d3f:CredentialHardening/',
  },
  {
    id: 'D3-DBAC',
    name: 'Database Access Control',
    tactic: 'Harden',
    description: 'Enforce parameterized queries and tightly scoped database accounts to prevent SQL-based extraction or execution.',
    mitigatesTechniques: ['T1190', 'T1005'],
    url: 'https://d3fend.mitre.org/technique/d3f:DatabaseQueryStringAnalysis/',
  },
];

export function severityFromCvss(cvss: number | undefined): SeverityBand {
  if (typeof cvss !== 'number' || Number.isNaN(cvss)) return 'unknown';
  if (cvss >= 9.0) return 'critical';
  if (cvss >= 7.0) return 'high';
  if (cvss >= 4.0) return 'medium';
  return 'low';
}

export function inferTechniquesFromText(text: string, domain: AttackDomain = 'enterprise'): string[] {
  const lower = text.toLowerCase();
  const hits = new Set<string>();

  if (lower.includes('remote code') || lower.includes('command injection') || lower.includes('rce') || lower.includes('arbitrary code')) {
    hits.add('T1190');
    hits.add('T1059');
  }
  if (lower.includes('sql injection') || lower.includes('sqli')) {
    hits.add('T1190');
  }
  if (lower.includes('deserializ') || lower.includes('log4j') || lower.includes('jndi')) {
    hits.add('T1190');
    hits.add('T1059');
  }
  if (lower.includes('authentication bypass') || lower.includes('auth bypass') || lower.includes('unauthenticated')) {
    hits.add('T1190');
    hits.add('T1078');
  }
  if (lower.includes('privilege escalation') || lower.includes('elevation of privilege') || lower.includes('root access')) {
    hits.add(domain === 'mobile' ? 'T1404' : 'T1068');
  }
  if (lower.includes('vpn') || lower.includes('gateway') || lower.includes('firewall') || lower.includes('edge')) {
    hits.add('T1133');
    hits.add('T1190');
  }
  if (lower.includes('web shell') || lower.includes('webshell') || lower.includes('file upload')) {
    hits.add('T1505.003');
  }
  if (lower.includes('ssrf') || lower.includes('request forgery')) {
    hits.add('T1090');
  }
  if (lower.includes('path traversal') || lower.includes('directory traversal')) {
    hits.add('T1083');
    hits.add('T1005');
  }
  if (lower.includes('session') || lower.includes('token') || lower.includes('cookie') || lower.includes('credential')) {
    hits.add('T1539');
    hits.add('T1552');
  }
  if (lower.includes('supply chain') || lower.includes('backdoor')) {
    hits.add('T1195.002');
  }
  if (lower.includes('phish') || lower.includes('outlook') || lower.includes('office') || lower.includes('document')) {
    hits.add('T1566');
    hits.add('T1203');
  }
  if (lower.includes('android') || lower.includes('ios') || lower.includes('iphone') || lower.includes('mobile') || lower.includes('mali')) {
    hits.add('T1404');
    hits.add('T1475');
  }
  if (lower.includes('plc') || lower.includes('scada') || lower.includes('ics') || lower.includes('hmi') || lower.includes('siemens') || lower.includes('rockwell') || lower.includes('schneider') || lower.includes('modbus')) {
    hits.add('T0866');
    hits.add('T0886');
    hits.add('T0807');
  }
  if (hits.size === 0) {
    hits.add(domain === 'ics' ? 'T0866' : domain === 'mobile' ? 'T1404' : 'T1190');
  }
  return Array.from(hits);
}

export const NODE_GROUP_META: Record<
  NodeGroup,
  { label: string; shortLabel: string; color: string; shape: string; description: string }
> = {
  cve: {
    label: 'Vulnerabilities (CVE / KEV)',
    shortLabel: 'CVE',
    color: '#DC2626',
    shape: 'diamond',
    description: 'Known exploited or high-severity vulnerability advisories from CISA KEV and NVD.',
  },
  cwe: {
    label: 'Weaknesses (CWE)',
    shortLabel: 'CWE',
    color: '#D97706',
    shape: 'round-rectangle',
    description: 'Root-cause software and hardware weakness classes from MITRE CWE.',
  },
  capec: {
    label: 'Attack Patterns (CAPEC)',
    shortLabel: 'CAPEC',
    color: '#EA580C',
    shape: 'triangle',
    description: 'Common exploitation mechanics linking CWE weaknesses to ATT&CK techniques.',
  },
  technique: {
    label: 'ATT&CK Techniques',
    shortLabel: 'Technique',
    color: '#2563EB',
    shape: 'ellipse',
    description: 'Adversary behaviors across Enterprise, Mobile, and ICS ATT&CK.',
  },
  subtechnique: {
    label: 'Sub-techniques',
    shortLabel: 'Sub-tech',
    color: '#3B82F6',
    shape: 'ellipse',
    description: 'Specific implementations under parent ATT&CK techniques.',
  },
  tactic: {
    label: 'ATT&CK Tactics',
    shortLabel: 'Tactic',
    color: '#475569',
    shape: 'hexagon',
    description: 'Adversary strategic objectives framing each stage of an intrusion.',
  },
  mitigation: {
    label: 'ATT&CK Mitigations',
    shortLabel: 'Mitigation',
    color: '#16A34A',
    shape: 'pentagon',
    description: 'Defensive security concepts and operational controls published by MITRE.',
  },
  d3fend: {
    label: 'D3FEND Countermeasures',
    shortLabel: 'D3FEND',
    color: '#0D9488',
    shape: 'tag',
    description: 'Technical countermeasures from the MITRE D3FEND defensive ontology.',
  },
  group: {
    label: 'Threat Groups',
    shortLabel: 'Group',
    color: '#7C3AED',
    shape: 'octagon',
    description: 'Tracked intrusion sets and APT groups associated with mapped techniques.',
  },
  software: {
    label: 'Malware & Tooling',
    shortLabel: 'Software',
    color: '#9333EA',
    shape: 'vee',
    description: 'Malware families and offensive tools leveraged during exploitation chains.',
  },
};

export const EDGE_RELATIONSHIP_LABEL: Record<EdgeRelationship, string> = {
  exploits_weakness: 'Exploits weakness',
  enables_pattern: 'Enables pattern',
  maps_to_technique: 'Maps to technique',
  belongs_to_tactic: 'Under tactic',
  mitigated_by: 'Mitigated by',
  defended_by: 'Defended by',
  subtechnique_of: 'Sub-technique of',
  used_by: 'Used by',
  uses_software: 'Uses software',
};
