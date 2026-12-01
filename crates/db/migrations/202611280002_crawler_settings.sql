-- Runtime-configurable crawler & pipeline settings editable from Admin UI
CREATE TABLE IF NOT EXISTS crawler_settings (
  id                         smallint PRIMARY KEY CHECK (id = 1),
  is_paused                  boolean NOT NULL DEFAULT false,
  fetch_concurrency          integer NOT NULL DEFAULT 50 CHECK (fetch_concurrency BETWEEN 1 AND 200),
  per_host_min_interval_secs integer NOT NULL DEFAULT 10 CHECK (per_host_min_interval_secs BETWEEN 1 AND 3600),
  connect_timeout_secs       integer NOT NULL DEFAULT 5 CHECK (connect_timeout_secs BETWEEN 2 AND 30),
  total_timeout_secs         integer NOT NULL DEFAULT 15 CHECK (total_timeout_secs BETWEEN 5 AND 60),
  max_redirects              integer NOT NULL DEFAULT 5 CHECK (max_redirects BETWEEN 0 AND 10),
  max_body_kb                integer NOT NULL DEFAULT 2048 CHECK (max_body_kb BETWEEN 128 AND 10240),
  refetch_after_days         integer NOT NULL DEFAULT 7 CHECK (refetch_after_days BETWEEN 1 AND 90),
  max_attempts               smallint NOT NULL DEFAULT 4 CHECK (max_attempts BETWEEN 1 AND 10),
  enable_browser_screenshot  boolean NOT NULL DEFAULT true,
  enable_rdap                boolean NOT NULL DEFAULT true,
  user_agent_contact         text NOT NULL DEFAULT 'https://websentinel.id/bot',
  t_llm                      smallint NOT NULL DEFAULT 20 CHECK (t_llm BETWEEN 0 AND 100),
  llm_daily_budget_usd       double precision NOT NULL DEFAULT 5.0 CHECK (llm_daily_budget_usd >= 0),
  updated_by                 bigint REFERENCES users(id),
  updated_at                 timestamptz NOT NULL DEFAULT now()
);

INSERT INTO crawler_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
