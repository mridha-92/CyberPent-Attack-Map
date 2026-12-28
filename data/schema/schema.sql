-- Portable PostgreSQL DDL reference matching src/types/knowledgeGraph.ts 1:1.
-- Option 2 runs on GitHub-only static JSON snapshots today; if you later attach
-- a PostgreSQL database (Cloud SQL, Neon, Supabase), apply this schema directly.

CREATE TABLE IF NOT EXISTS relationship_types (
  type TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  description TEXT NOT NULL,
  allowed_source_types TEXT[] NOT NULL,
  allowed_target_types TEXT[] NOT NULL,
  directed BOOLEAN NOT NULL DEFAULT TRUE,
  allow_shared_technique_inference BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS entities (
  id UUID PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN (
    'tactic','technique','sub_technique','mitigation','detection_strategy',
    'group','campaign','malware','tool',
    'cve','cwe','capec','vendor','product',
    'advisory','report','case_study',
    'indicator'
  )),
  namespace TEXT NOT NULL,
  external_id TEXT NOT NULL,
  name TEXT NOT NULL,
  attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','deprecated','revoked')),
  is_restricted BOOLEAN NOT NULL DEFAULT FALSE,
  private_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (namespace, external_id)
);

CREATE INDEX IF NOT EXISTS idx_entities_type_status ON entities (type, status);
CREATE INDEX IF NOT EXISTS idx_entities_name_lower ON entities (LOWER(name));

CREATE TABLE IF NOT EXISTS aliases (
  id UUID PRIMARY KEY,
  entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  alias TEXT NOT NULL,
  normalized_alias TEXT NOT NULL,
  source TEXT NOT NULL,
  is_restricted BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_aliases_normalized ON aliases (normalized_alias);
CREATE INDEX IF NOT EXISTS idx_aliases_entity_id ON aliases (entity_id);

CREATE TABLE IF NOT EXISTS relationships (
  id UUID PRIMARY KEY,
  source_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  target_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  type TEXT NOT NULL REFERENCES relationship_types(type),
  review_status TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('approved','pending','rejected')),
  is_restricted BOOLEAN NOT NULL DEFAULT FALSE,
  private_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (source_id, target_id, type)
);

CREATE INDEX IF NOT EXISTS idx_relationships_source ON relationships (source_id, type, review_status);
CREATE INDEX IF NOT EXISTS idx_relationships_target ON relationships (target_id, type, review_status);

CREATE TABLE IF NOT EXISTS evidence (
  id UUID PRIMARY KEY,
  relationship_id UUID NOT NULL REFERENCES relationships(id) ON DELETE CASCADE,
  method TEXT NOT NULL CHECK (method IN ('official','analyst','inferred')),
  source TEXT NOT NULL,
  url TEXT NOT NULL CHECK (url ~* '^https?://'),
  excerpt TEXT NOT NULL DEFAULT '',
  source_version TEXT NOT NULL,
  published_at TIMESTAMPTZ,
  retrieved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  is_restricted BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_evidence_relationship ON evidence (relationship_id, method);

CREATE TABLE IF NOT EXISTS metric_history (
  id UUID PRIMARY KEY,
  entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  metric TEXT NOT NULL,
  value JSONB NOT NULL,
  version TEXT NOT NULL,
  source TEXT NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_metric_history_lookup
  ON metric_history (entity_id, metric, recorded_at DESC);

CREATE TABLE IF NOT EXISTS merge_candidates (
  id UUID PRIMARY KEY,
  entity_a_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  entity_b_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  similarity_score NUMERIC(4,3) NOT NULL CHECK (similarity_score >= 0 AND similarity_score <= 1),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','merged','dismissed')),
  reviewed_by TEXT,
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (entity_a_id <> entity_b_id)
);

CREATE TABLE IF NOT EXISTS raw_snapshots (
  source_id TEXT PRIMARY KEY,
  source_name TEXT NOT NULL,
  url TEXT NOT NULL CHECK (url ~* '^https://'),
  format TEXT NOT NULL,
  license TEXT NOT NULL,
  version TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  byte_length BIGINT NOT NULL,
  retrieved_at TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok','stale','failed'))
);

CREATE TABLE IF NOT EXISTS change_log (
  id UUID PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('create','update','approve','reject','merge','revert')),
  target_table TEXT NOT NULL,
  target_id TEXT NOT NULL,
  before_state JSONB,
  after_state JSONB,
  reverted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
