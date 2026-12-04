-- Hackathon 303 Forensics & Submission Tracking

CREATE TABLE IF NOT EXISTS domain_forensics (
  domain_id  bigint PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  forensics  jsonb NOT NULL DEFAULT '{}',
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE SEQUENCE IF NOT EXISTS hackathon_sub_seq;

CREATE TABLE IF NOT EXISTS hackathon_submissions (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  submission_id  text NOT NULL UNIQUE,
  domain_id      bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  cluster_id     bigint REFERENCES clusters(id) ON DELETE SET NULL,
  seed_domain    text NOT NULL,
  category_claim text NOT NULL,
  found_at       timestamptz NOT NULL,
  claims_json    jsonb NOT NULL,
  score_raw      integer NOT NULL DEFAULT 0,
  score_capped   integer NOT NULL DEFAULT 0,
  edit_count     integer NOT NULL DEFAULT 0,
  submitted_at   timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS hackathon_submissions_domain_idx
  ON hackathon_submissions (domain_id, created_at DESC);
