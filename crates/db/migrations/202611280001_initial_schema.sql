-- WebSentinel ID initial schema (PRD Section 8.2)
CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TYPE source_kind     AS ENUM ('ct_stream','search_api','threat_feed','link_mining','manual','redirect');
CREATE TYPE domain_status   AS ENUM ('discovered','queued','fetching','fetch_failed','analyzing',
                                     'dismissed','low_risk','pending_review','confirmed','rejected',
                                     'reported','resolved');
CREATE TYPE liveness        AS ENUM ('unknown','up','down','blocked_suspected','moved');
CREATE TYPE threat_category AS ENUM ('online_gambling','phishing','online_scam','illegal_lending',
                                     'illegal_investment','other_illegal','benign','unknown');
CREATE TYPE verdict         AS ENUM ('likely','suspected','low','benign');
CREATE TYPE fetch_method    AS ENUM ('http','browser');
CREATE TYPE entity_kind     AS ENUM ('bank_account','ewallet','qris','phone','whatsapp','telegram',
                                     'email','crypto_address','analytics_id','favicon_hash','ip','nameserver');
CREATE TYPE review_decision AS ENUM ('confirm','reject','need_info');
CREATE TYPE report_status   AS ENUM ('draft','ready','submitted','acknowledged','actioned','rejected','closed');
CREATE TYPE report_channel  AS ENUM ('aduankonten_web','aduankonten_wa','stop_judol_wa','aduannomor','satgas_pasti','other');
CREATE TYPE user_role       AS ENUM ('admin','reviewer','viewer');
CREATE TYPE lexicon_match   AS ENUM ('phrase','token','regex');

CREATE TABLE users (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email         citext NOT NULL UNIQUE,
  display_name  text   NOT NULL,
  password_hash text   NOT NULL,
  role          user_role NOT NULL DEFAULT 'reviewer',
  is_active     boolean NOT NULL DEFAULT true,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz
);

CREATE TABLE sources (
  id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name                 text NOT NULL UNIQUE,
  kind                 source_kind NOT NULL,
  config               jsonb NOT NULL DEFAULT '{}',
  interval_secs        integer NOT NULL CHECK (interval_secs >= 60),
  trust_level          smallint NOT NULL DEFAULT 1 CHECK (trust_level BETWEEN 0 AND 2),
  is_enabled           boolean NOT NULL DEFAULT true,
  next_run_at          timestamptz NOT NULL DEFAULT now(),
  last_run_at          timestamptz,
  consecutive_failures integer NOT NULL DEFAULT 0,
  created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE discovery_runs (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source_id       bigint NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running','ok','partial','failed')),
  candidates_seen integer NOT NULL DEFAULT 0,
  new_domains     integer NOT NULL DEFAULT 0,
  error           text
);
CREATE INDEX discovery_runs_source_idx ON discovery_runs (source_id, started_at DESC);

CREATE TABLE lexicon_terms (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  term        text NOT NULL,
  match_kind  lexicon_match NOT NULL DEFAULT 'phrase',
  tier        smallint NOT NULL CHECK (tier BETWEEN 1 AND 3),
  category    threat_category NOT NULL,
  applies_to  text[] NOT NULL DEFAULT '{content,host}'
              CHECK (applies_to <@ ARRAY['content','host','search_query']),
  is_active   boolean NOT NULL DEFAULT true,
  origin      text NOT NULL DEFAULT 'seed' CHECK (origin IN ('seed','admin','suggested')),
  note        text,
  created_by  bigint REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (term, match_kind, category)
);

CREATE TABLE clusters (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  label      text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE domains (
  id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  site_key           text NOT NULL UNIQUE,
  host_display       text NOT NULL,
  is_shared_host     boolean NOT NULL DEFAULT false,
  status             domain_status NOT NULL DEFAULT 'discovered',
  status_changed_at  timestamptz NOT NULL DEFAULT now(),
  liveness           liveness NOT NULL DEFAULT 'unknown',
  category           threat_category NOT NULL DEFAULT 'unknown',
  risk_score         smallint CHECK (risk_score BETWEEN 0 AND 100),
  verdict            verdict,
  review_priority    integer NOT NULL DEFAULT 0,
  latest_analysis_id bigint,
  latest_snapshot_id bigint,
  sources_count      smallint NOT NULL DEFAULT 1,
  fetch_attempts     smallint NOT NULL DEFAULT 0,
  first_seen_at      timestamptz NOT NULL DEFAULT now(),
  last_seen_at       timestamptz NOT NULL DEFAULT now(),
  last_fetched_at    timestamptz,
  next_recheck_at    timestamptz,
  cluster_id         bigint REFERENCES clusters(id) ON DELETE SET NULL
);

CREATE TABLE urls (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain_id     bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  url           text   NOT NULL,
  url_hash      bytea  NOT NULL UNIQUE,
  first_seen_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX urls_domain_idx ON urls (domain_id);

CREATE TABLE discoveries (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain_id       bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  url_id          bigint REFERENCES urls(id) ON DELETE SET NULL,
  source_id       bigint NOT NULL REFERENCES sources(id),
  run_id          bigint REFERENCES discovery_runs(id) ON DELETE SET NULL,
  matched_term    text,
  lexicon_version text,
  context         jsonb NOT NULL DEFAULT '{}',
  discovered_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX discoveries_domain_idx ON discoveries (domain_id, discovered_at DESC);
CREATE INDEX discoveries_source_idx ON discoveries (source_id, discovered_at DESC);

CREATE TABLE snapshots (
  id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain_id             bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  url_id                bigint REFERENCES urls(id) ON DELETE SET NULL,
  fetched_at            timestamptz NOT NULL DEFAULT now(),
  method                fetch_method NOT NULL,
  profile               text NOT NULL DEFAULT 'desktop' CHECK (profile IN ('desktop','mobile')),
  requested_url         text NOT NULL,
  final_url             text,
  http_status           smallint,
  error_code            text,
  redirect_chain        jsonb NOT NULL DEFAULT '[]',
  response_headers      jsonb NOT NULL DEFAULT '{}',
  title                 text,
  text_content          text,
  text_tsv              tsvector GENERATED ALWAYS AS
                          (to_tsvector('simple', coalesce(title,'') || ' ' || coalesce(text_content,''))) STORED,
  text_sha256           bytea,
  html_sha256           bytea,
  html_object_key       text,
  screenshot_object_key text,
  screenshot_sha256     bytea,
  dns                   jsonb,
  tls                   jsonb,
  bytes_downloaded      integer,
  duration_ms           integer
);
CREATE INDEX snapshots_domain_idx ON snapshots (domain_id, fetched_at DESC);
CREATE INDEX snapshots_tsv_idx    ON snapshots USING gin (text_tsv);
CREATE INDEX snapshots_text_hash  ON snapshots (text_sha256);

ALTER TABLE domains
  ADD CONSTRAINT domains_latest_snapshot_fk FOREIGN KEY (latest_snapshot_id) REFERENCES snapshots(id) ON DELETE SET NULL;

CREATE TABLE domain_intel (
  domain_id     bigint PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  registered_at timestamptz,
  expires_at    timestamptz,
  registrar     text,
  nameservers   text[],
  rdap_raw      jsonb,
  fetched_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE analyses (
  id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain_id        bigint NOT NULL REFERENCES domains(id)   ON DELETE CASCADE,
  snapshot_id      bigint NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  heuristic_score  smallint NOT NULL CHECK (heuristic_score BETWEEN 0 AND 100),
  lexicon_version  text,
  llm_used         boolean NOT NULL DEFAULT false,
  audit_sample     boolean NOT NULL DEFAULT false,
  llm_provider     text,
  llm_model        text NOT NULL DEFAULT '',
  prompt_version   text NOT NULL DEFAULT '',
  llm_category     threat_category,
  llm_risk         smallint CHECK (llm_risk BETWEEN 0 AND 100),
  llm_confidence   real CHECK (llm_confidence BETWEEN 0 AND 1),
  final_category   threat_category NOT NULL,
  final_score      smallint NOT NULL CHECK (final_score BETWEEN 0 AND 100),
  verdict          verdict NOT NULL,
  summary          text,
  reasons          jsonb NOT NULL DEFAULT '[]',
  needs_attention  boolean NOT NULL DEFAULT false,
  llm_raw          jsonb,
  input_tokens     integer,
  output_tokens    integer,
  cost_usd         numeric(10,6),
  latency_ms       integer,
  fallback_reason  text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (snapshot_id, prompt_version, llm_model)
);
CREATE INDEX analyses_domain_idx ON analyses (domain_id, created_at DESC);

ALTER TABLE domains
  ADD CONSTRAINT domains_latest_analysis_fk FOREIGN KEY (latest_analysis_id) REFERENCES analyses(id) ON DELETE SET NULL;

CREATE TABLE entities (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind           entity_kind NOT NULL,
  provider       text NOT NULL DEFAULT '',
  value          text NOT NULL,
  strength       smallint NOT NULL CHECK (strength BETWEEN 0 AND 2),
  is_known_legit boolean NOT NULL DEFAULT false,
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (kind, provider, value)
);

CREATE TABLE domain_entities (
  domain_id     bigint NOT NULL REFERENCES domains(id)  ON DELETE CASCADE,
  entity_id     bigint NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  snapshot_id   bigint REFERENCES snapshots(id) ON DELETE SET NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (domain_id, entity_id)
);
CREATE INDEX domain_entities_entity_idx ON domain_entities (entity_id);

CREATE TABLE reviews (
  id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain_id          bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  analysis_id        bigint NOT NULL REFERENCES analyses(id),
  reviewer_id        bigint NOT NULL REFERENCES users(id),
  decision           review_decision NOT NULL,
  corrected_category threat_category,
  notes              text,
  created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX reviews_domain_idx ON reviews (domain_id, created_at DESC);

CREATE SEQUENCE report_no_seq;

CREATE TABLE reports (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  report_no      text NOT NULL UNIQUE,
  title          text NOT NULL,
  channel        report_channel NOT NULL,
  status         report_status NOT NULL DEFAULT 'draft',
  summary        text NOT NULL,
  payload        jsonb NOT NULL DEFAULT '{}',
  pdf_object_key text,
  external_ref   text,
  created_by     bigint NOT NULL REFERENCES users(id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  submitted_at   timestamptz,
  closed_at      timestamptz
);

CREATE TABLE report_items (
  report_id   bigint NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  domain_id   bigint NOT NULL REFERENCES domains(id),
  url_id      bigint REFERENCES urls(id),
  snapshot_id bigint NOT NULL REFERENCES snapshots(id),
  analysis_id bigint NOT NULL REFERENCES analyses(id),
  PRIMARY KEY (report_id, domain_id)
);

CREATE TABLE report_events (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  report_id   bigint NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  from_status report_status,
  to_status   report_status NOT NULL,
  actor_id    bigint NOT NULL REFERENCES users(id),
  note        text,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE liveness_checks (
  id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain_id        bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  checked_at       timestamptz NOT NULL DEFAULT now(),
  result           liveness NOT NULL,
  http_status      smallint,
  dns_resolves     boolean,
  final_url        text,
  simhash_distance smallint,
  snapshot_id      bigint REFERENCES snapshots(id) ON DELETE SET NULL,
  vantage          text NOT NULL DEFAULT 'default'
);
CREATE INDEX liveness_domain_idx ON liveness_checks (domain_id, checked_at DESC);

CREATE TABLE allowlist (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  pattern    text NOT NULL UNIQUE,
  match_kind text NOT NULL CHECK (match_kind IN ('exact','suffix')),
  reason     text NOT NULL,
  created_by bigint REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE dead_letters (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  stream      text NOT NULL,
  payload     jsonb NOT NULL,
  error       text NOT NULL,
  attempts    smallint NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  requeued_at timestamptz
);

CREATE TABLE audit_log (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id    bigint REFERENCES users(id),
  action      text NOT NULL,
  entity_type text NOT NULL,
  entity_id   bigint,
  meta        jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_entity_idx ON audit_log (entity_type, entity_id, created_at DESC);

CREATE TABLE eval_labels (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  snapshot_id bigint NOT NULL UNIQUE REFERENCES snapshots(id) ON DELETE CASCADE,
  label       threat_category NOT NULL,
  split       text NOT NULL CHECK (split IN ('calibration','test')),
  labeled_by  bigint REFERENCES users(id),
  labeled_at  timestamptz NOT NULL DEFAULT now()
);

-- Persisted SSE event log for deterministic Last-Event-ID replay (FR-7.1)
CREATE TABLE system_events (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_type  text NOT NULL,
  domain_id   bigint REFERENCES domains(id) ON DELETE SET NULL,
  site_key    text,
  status      text,
  verdict     text,
  risk_score  smallint,
  message     text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX system_events_created_idx ON system_events (created_at DESC);

CREATE INDEX domains_review_queue_idx ON domains (review_priority DESC, id) WHERE status = 'pending_review';
CREATE INDEX domains_status_idx       ON domains (status, status_changed_at);
CREATE INDEX domains_recheck_idx      ON domains (next_recheck_at) WHERE next_recheck_at IS NOT NULL;
CREATE INDEX domains_cluster_idx      ON domains (cluster_id) WHERE cluster_id IS NOT NULL;
CREATE INDEX domains_site_key_trgm    ON domains USING gin (site_key gin_trgm_ops);
