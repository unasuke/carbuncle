-- Carbuncle DNS — Telemetry SQLite schema, contract_version = 1
--
-- Canonical DDL frozen by Phase 2. `lib/carbuncle/resolver/shared/telemetry_db.rb`
-- creates the same tables in code (with `CREATE TABLE IF NOT EXISTS`); this
-- file exists so external consumers (carbuncle-web, ad hoc sqlite3 CLI users)
-- can rely on a single source of truth.
--
-- See `control/schema/README.md` for enumeration values, partition naming
-- (UTC), and backwards-compatibility rules.

-- ---------------------------------------------------------------------------
-- meta: arbitrary key/value pairs scoped to the database file.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);

-- Bootstrap value (TelemetryDB#ensure_meta! inserts this on first open).
-- INSERT OR IGNORE so re-running this script is a no-op.
INSERT OR IGNORE INTO meta (key, value) VALUES ('contract_version', '1');

-- ---------------------------------------------------------------------------
-- queries_YYYYMMDD: one row per recorded query.
--
-- The actual table name embeds the UTC date of the row's `ts` column.
-- TelemetryDB#insert_query creates the table (and the three indexes below)
-- on first encounter with `CREATE TABLE IF NOT EXISTS`.
--
-- Under `logging.query_log = blocked_only` (default), `decision = 'allow'`
-- rows are NOT inserted here; their count lives only in stats_hourly.total
-- (see TelemetryDB#rollup_hour's `extra_total` argument).
--
-- The template below uses the literal `queries_YYYYMMDD` so that running
-- this file directly creates an empty template table. Real partitions
-- (queries_20260523, queries_20260524, ...) are created lazily at runtime.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS queries_YYYYMMDD (
  ts           INTEGER NOT NULL,    -- epoch milliseconds, UTC
  client       TEXT    NOT NULL,    -- client IP address (no port)
  qname        TEXT    NOT NULL,    -- lowercase, trailing dot
  qtype        INTEGER NOT NULL,    -- IANA DNS RRTYPE code
  decision     TEXT    NOT NULL,    -- enum, see README
  upstream     TEXT,                -- authoritative IP if resolved iteratively
  cache        TEXT    NOT NULL,    -- enum: hit | miss | coalesced | stale
  latency_ms   REAL    NOT NULL,    -- monotonic delta, recv -> send
  dnssec_state TEXT,                -- enum: secure | insecure | bogus | indeterminate | NULL
  rcode        INTEGER NOT NULL,    -- DNS RCODE (0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN, 5=REFUSED, ...)
  -- Additive in Phase 3 (still contract v1). Which engine recorded the row.
  -- Open enum: 'ractor' | 'fiber' today. On existing pre-engine DBs the column
  -- is added via `ALTER TABLE ... ADD COLUMN engine TEXT NOT NULL DEFAULT
  -- 'ractor'`, backfilling old rows to 'ractor' (they all predate FiberEngine).
  engine       TEXT    NOT NULL     -- enum: ractor | fiber (open)
);

CREATE INDEX IF NOT EXISTS idx_queries_YYYYMMDD_ts       ON queries_YYYYMMDD(ts DESC);
CREATE INDEX IF NOT EXISTS idx_queries_YYYYMMDD_decision ON queries_YYYYMMDD(decision, ts DESC);
CREATE INDEX IF NOT EXISTS idx_queries_YYYYMMDD_qname    ON queries_YYYYMMDD(qname);

-- ---------------------------------------------------------------------------
-- stats_hourly: one row per UTC hour, UPSERT'd by TelemetryDB#rollup_hour.
--
-- `provisional = 1` marks the current (in-progress) hour, refreshed every
-- 5 minutes (ADR-024). `provisional = 0` marks finalized hours.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS stats_hourly (
  hour            INTEGER PRIMARY KEY,  -- start of hour, epoch ms (UTC)
  total           INTEGER NOT NULL DEFAULT 0,
  blocked         INTEGER NOT NULL DEFAULT 0,
  cached          INTEGER NOT NULL DEFAULT 0,
  avg_latency_ms  REAL,
  p99_latency_ms  REAL,                  -- nullable; Phase 3 fills this in
  provisional     INTEGER NOT NULL DEFAULT 0, -- 0 = finalized, 1 = in-progress hour
  -- Additive in Phase 4 (still contract v1). Per-dnssec_state query counts for
  -- the hour. Sourced from an in-memory per-hour tally (NOT SUM'd from queries_*),
  -- so allow queries dropped under query_log=blocked_only are still counted. On
  -- existing pre-Phase-4 DBs these are added via `ALTER TABLE ... ADD COLUMN ...
  -- NOT NULL DEFAULT 0`. See README §4.3 / §4.7.
  dnssec_secure        INTEGER NOT NULL DEFAULT 0,
  dnssec_insecure      INTEGER NOT NULL DEFAULT 0,
  dnssec_bogus         INTEGER NOT NULL DEFAULT 0,
  dnssec_indeterminate INTEGER NOT NULL DEFAULT 0,
  -- Additive in Phase 5 (still contract v1). Per-hour encrypted-transport
  -- counters (ADR-051 / ADR-058 / ADR-063). Same in-memory per-hour
  -- tally as dnssec_*; added to existing DBs via ALTER TABLE. See README §4.8.
  dot_iterator_handshake_ok   INTEGER NOT NULL DEFAULT 0,
  dot_iterator_handshake_fail INTEGER NOT NULL DEFAULT 0,
  dot_iterator_query_fail     INTEGER NOT NULL DEFAULT 0,
  dot_iterator_all_failed     INTEGER NOT NULL DEFAULT 0,
  dot_listener_handshake_ok   INTEGER NOT NULL DEFAULT 0,
  dot_listener_handshake_fail INTEGER NOT NULL DEFAULT 0,
  dot_listener_queries        INTEGER NOT NULL DEFAULT 0,
  dot_listener_conn_refused   INTEGER NOT NULL DEFAULT 0,
  doh_listener_handshake_ok   INTEGER NOT NULL DEFAULT 0,
  doh_listener_handshake_fail INTEGER NOT NULL DEFAULT 0,
  doh_listener_queries        INTEGER NOT NULL DEFAULT 0,
  doh_listener_conn_refused   INTEGER NOT NULL DEFAULT 0,
  -- ADoT (RFC 9539, ADR-063): queries sent to authoritative servers.
  adot_sent_encrypted         INTEGER NOT NULL DEFAULT 0,
  adot_sent_cleartext         INTEGER NOT NULL DEFAULT 0,
  adot_handshake_ok           INTEGER NOT NULL DEFAULT 0,
  adot_handshake_fail         INTEGER NOT NULL DEFAULT 0,
  adot_probe_ok               INTEGER NOT NULL DEFAULT 0,
  adot_fallback               INTEGER NOT NULL DEFAULT 0
);

-- ---------------------------------------------------------------------------
-- stats_hourly_by_engine: per-engine breakdown of the same hour bucket.
-- Additive in Phase 3 (still contract v1). One row per (UTC hour, engine),
-- UPSERT'd by TelemetryDB#rollup_hour alongside stats_hourly. Never deleted
-- (hour×engine stays small). Under query_log=blocked_only, the allow count not
-- present in queries_* (rollup's extra_total) is attributed to the engine that
-- performed the rollup.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS stats_hourly_by_engine (
  hour            INTEGER NOT NULL,           -- start of hour, epoch ms (UTC)
  engine          TEXT    NOT NULL,           -- enum: ractor | fiber (open)
  total           INTEGER NOT NULL DEFAULT 0,
  blocked         INTEGER NOT NULL DEFAULT 0,
  cached          INTEGER NOT NULL DEFAULT 0,
  avg_latency_ms  REAL,
  p99_latency_ms  REAL,                        -- nullable; not yet filled
  provisional     INTEGER NOT NULL DEFAULT 0,  -- 0 = finalized, 1 = in-progress hour
  -- Additive in Phase 4 (still contract v1). Same dnssec_* counts as stats_hourly,
  -- attributed entirely to the engine that performed the rollup (the tally is not
  -- SUM'd from the partition; other engines' rows get 0). See README §4.3 / §4.7.
  dnssec_secure        INTEGER NOT NULL DEFAULT 0,
  dnssec_insecure      INTEGER NOT NULL DEFAULT 0,
  dnssec_bogus         INTEGER NOT NULL DEFAULT 0,
  dnssec_indeterminate INTEGER NOT NULL DEFAULT 0,
  -- Additive in Phase 5 (still contract v1). Per-hour encrypted-transport
  -- counters (ADR-051 / ADR-058 / ADR-063). Same in-memory per-hour
  -- tally as dnssec_*; added to existing DBs via ALTER TABLE. See README §4.8.
  dot_iterator_handshake_ok   INTEGER NOT NULL DEFAULT 0,
  dot_iterator_handshake_fail INTEGER NOT NULL DEFAULT 0,
  dot_iterator_query_fail     INTEGER NOT NULL DEFAULT 0,
  dot_iterator_all_failed     INTEGER NOT NULL DEFAULT 0,
  dot_listener_handshake_ok   INTEGER NOT NULL DEFAULT 0,
  dot_listener_handshake_fail INTEGER NOT NULL DEFAULT 0,
  dot_listener_queries        INTEGER NOT NULL DEFAULT 0,
  dot_listener_conn_refused   INTEGER NOT NULL DEFAULT 0,
  doh_listener_handshake_ok   INTEGER NOT NULL DEFAULT 0,
  doh_listener_handshake_fail INTEGER NOT NULL DEFAULT 0,
  doh_listener_queries        INTEGER NOT NULL DEFAULT 0,
  doh_listener_conn_refused   INTEGER NOT NULL DEFAULT 0,
  -- ADoT (RFC 9539, ADR-063): queries sent to authoritative servers.
  adot_sent_encrypted         INTEGER NOT NULL DEFAULT 0,
  adot_sent_cleartext         INTEGER NOT NULL DEFAULT 0,
  adot_handshake_ok           INTEGER NOT NULL DEFAULT 0,
  adot_handshake_fail         INTEGER NOT NULL DEFAULT 0,
  adot_probe_ok               INTEGER NOT NULL DEFAULT 0,
  adot_fallback               INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, engine)
);
