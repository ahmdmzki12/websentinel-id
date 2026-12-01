-- Dual-Profile Cloaking Detection & Institutional Compromised Subpath / CSIRT Notice

ALTER TYPE report_channel ADD VALUE IF NOT EXISTS 'csirt_notice';

ALTER TABLE snapshots
  DROP CONSTRAINT IF EXISTS snapshots_profile_check;

ALTER TABLE snapshots
  ADD CONSTRAINT snapshots_profile_check
  CHECK (profile IN ('desktop', 'mobile', 'mobile_google_ref'));

ALTER TABLE domains
  ADD COLUMN IF NOT EXISTS is_cloaked boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS cloaking_summary jsonb,
  ADD COLUMN IF NOT EXISTS is_institutional boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS institution_kind text;

CREATE INDEX IF NOT EXISTS domains_is_cloaked_idx ON domains (id DESC) WHERE is_cloaked = true;
CREATE INDEX IF NOT EXISTS domains_is_institutional_idx ON domains (id DESC) WHERE is_institutional = true;

ALTER TABLE crawler_settings
  ADD COLUMN IF NOT EXISTS enable_cloaking_probe boolean NOT NULL DEFAULT true;
