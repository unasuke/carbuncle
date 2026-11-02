# Carbuncle DNS — Telemetry SQLite schema (contract_version = 1)

Canonical DDL: [`v1.sql`](v1.sql). Runtime equivalent: [`lib/carbuncle/resolver/shared/telemetry_db.rb`](../../lib/carbuncle/resolver/shared/telemetry_db.rb).

This document is the source of truth for **enumeration values, partition naming, and backwards-compatibility rules**. External consumers (notably `carbuncle-web`) MUST pin to `contract_version = 1` and follow the rules below before reading any row.

---

## 1. contract_version

- Source of truth: `Carbuncle::Resolver::Shared::Contract::VERSION`
- Exposed via:
  - `meta.contract_version` (text "1", set on first DB open)
  - `engine_info` JSON-RPC response (integer 1)
  - `control/openapi.yaml` top-level `contract_version:` key

Phase 2 freezes contract v1. A future migration that breaks any of the rules in §6 below MUST bump this to 2 and add a row to design doc §8.5's compatibility matrix.

---

## 2. Tables

| table              | scope         | grow rate                    | retention                              |
|--------------------|---------------|------------------------------|----------------------------------------|
| `meta`             | per-file      | a handful of rows            | never deleted                          |
| `queries_YYYYMMDD` | one per UTC day | one row per non-`allow` query (or per query if `query_log=full`) | dropped after `telemetry.retention_days` days (default 30) |
| `stats_hourly`     | per-file      | one row per UTC hour         | never deleted (small enough)           |
| `stats_hourly_by_engine` | per-file | one row per UTC hour × engine | never deleted (small enough)         |

`stats_hourly_by_engine` (added in Phase 3, additive — still contract v1) is the per-engine breakdown of `stats_hourly`: `PRIMARY KEY (hour, engine)`, same value columns. UPSERT'd by `TelemetryDB#rollup_hour` alongside `stats_hourly`. Under `query_log=blocked_only`, the allow rows not stored in `queries_*` are tallied in memory per hour and folded into `total`, `cached` and `avg_latency_ms` by `rollup_hour` (`extra_total`, `extra_cached`, `extra_latency_sum_ms`); `avg_latency_ms` is the mean over every query of the hour. In `stats_hourly_by_engine` that tally is attributed to the engine that performed the rollup. Like the DNSSEC tally (§4.7), it loses the in-progress hour's share across a restart.

Both `stats_hourly` and `stats_hourly_by_engine` also carry four Phase 4 `dnssec_*` columns and the Phase 5 `dot_*` (8) / `doh_*` (4) / `adot_*` (6) columns (all additive — still contract v1); see §4.7 and §4.8.

`queries_*` partitions are created lazily by `TelemetryDB#insert_query` the first time a row with a date in that partition arrives. Indexes are created at the same moment.

---

## 3. Partition naming

- Format: `queries_YYYYMMDD` where `YYYYMMDD` is the **UTC** date of the row's `ts` column.
- Boundary: a row with `ts = 2026-05-23T23:59:59.999Z` goes into `queries_20260523`. A row with `ts = 2026-05-24T00:00:00.000Z` goes into `queries_20260524`. **No JST conversion at write time.** carbuncle-web translates to the operator's TZ at display.
- Rationale: keeps the schema portable across servers in different TZs and across clustering scenarios (Phase 5+).

---

## 4. Enumerations

### 4.1 `decision`

| value             | meaning                                                              |
|-------------------|----------------------------------------------------------------------|
| `allow`           | resolved upstream and forwarded to client. **Not** inserted under `query_log=blocked_only`. |
| `block_nxdomain`  | blocked by policy, responded NXDOMAIN                                |
| `block_refused`   | blocked by policy, responded REFUSED                                 |
| `block_null`      | blocked by policy, responded with A 0.0.0.0 / AAAA ::                |
| `refused`         | refused for non-policy reasons (e.g. unsupported opcode, recursion disabled) |
| `rate_limited`    | per-client QPS / burst exceeded; query dropped or responded with `REFUSED` |

Future versions may add values. Consumers MUST treat unknown values as `allow`-equivalent for total counts, but MUST NOT classify them as `blocked`. The `BLOCKED_DECISIONS` constant in `telemetry_db.rb` lists the values that count toward `stats_hourly.blocked`.

### 4.2 `cache`

| value       | meaning                                                                  |
|-------------|--------------------------------------------------------------------------|
| `hit`       | served from worker-local or central cache                                |
| `miss`      | resolved upstream (cache empty or expired)                               |
| `coalesced` | a concurrent in-flight request for the same (qname, qtype, qclass) was reused |
| `stale`     | serve-stale path (cached entry past TTL but within stale window)         |
| `local`     | answered from an RFC 6303 locally served zone (design doc ADR-060); never went upstream |

The `CACHED_VALUES` constant (`hit`, `coalesced`, `stale`) is what counts toward `stats_hourly.cached`.

### 4.3 `dnssec_state`

| value           | meaning                                                |
|-----------------|--------------------------------------------------------|
| `secure`        | validated bogus-free chain back to a trust anchor      |
| `insecure`      | explicit insecure delegation chain                     |
| `bogus`         | validation failure (SERVFAIL returned to client)       |
| `indeterminate` | validation not attempted (Phase 2: default everywhere) |
| `NULL`          | recorded when DNSSEC layer is disabled                 |

Phase 2 always writes `indeterminate` or `NULL` (DNSSEC validation lands in Phase 4).

### 4.4 `rcode`

Plain DNS RCODE integers (IANA registry). Most common: 0 (NOERROR), 2 (SERVFAIL), 3 (NXDOMAIN), 5 (REFUSED).

### 4.6 `engine`

Which engine recorded the row (also the `engine` column of `stats_hourly_by_engine`). Added in Phase 3.

| value    | meaning                                    |
|----------|--------------------------------------------|
| `ractor` | recorded by the RactorEngine               |
| `fiber`  | recorded by the FiberEngine                |

**Open enum.** A resolver process runs exactly one engine at a time, so within a single run `engine` is constant; it distinguishes records across runs / engine switches that share a telemetry DB. Future versions may add engine values — consumers MUST treat an unknown `engine` value as an opaque label and still count it toward totals (do not drop it), exactly as for `decision` (§4.1).

Rows recorded **before** the `engine` column existed are all `ractor` (FiberEngine did not yet exist); see §6 rule 6 for the migration.

### 4.7 `stats_hourly` / `stats_hourly_by_engine` dnssec_* columns (Phase 4, additive)

Four per-hour DNSSEC counts, one column per `dnssec_state`:

| column                 | counts queries whose dnssec_state was |
|------------------------|---------------------------------------|
| `dnssec_secure`        | `secure`        |
| `dnssec_insecure`      | `insecure`      |
| `dnssec_bogus`         | `bogus`         |
| `dnssec_indeterminate` | `indeterminate` |

Queries with `dnssec_state = NULL` (DNSSEC layer disabled) are not counted in any
of the four.

**Source — in-memory tally, not the partition.** Unlike `total`/`blocked`/`cached`
(which `rollup_hour` aggregates from `queries_*`, plus the blocked_only allow tally
of §2 for `total`/`cached`), these four are written from an
in-memory per-hour tally kept by the resolver and are **never SUM'd from
`queries_*`**. This is deliberate: under `query_log=blocked_only` the `allow` rows
— exactly the queries DNSSEC protects — are not stored in `queries_*`, so a
partition SUM would report zero. The tally counts every query regardless of the
`blocked_only` skip, so the four columns are correct in all `query_log` modes.

In `stats_hourly_by_engine`, the whole tally is attributed to the engine that
performed the rollup (other engines' rows get 0), mirroring `extra_total` (§2).

**Provisional volatility.** The tally is in-memory, so the DNSSEC counts of the
current in-progress (`provisional = 1`) hour are partially lost across a resolver
restart. Finalized (`provisional = 0`) hours are stable. This is intrinsic to
`blocked_only`, where the `allow` rows are never persisted.

### 4.8 `stats_hourly` / `stats_hourly_by_engine` dot_* / doh_* / adot_* columns (Phase 5, additive)

Per-hour counts for the encrypted transports, one column per event. Still
contract v1 — a reader that selects by name is unaffected.

`dot_*` (8 columns, ADR-051): `dot_iterator_handshake_ok`,
`dot_iterator_handshake_fail`, `dot_iterator_query_fail`,
`dot_iterator_all_failed`, `dot_listener_handshake_ok`,
`dot_listener_handshake_fail`, `dot_listener_queries`,
`dot_listener_conn_refused`. The `iterator_*` half moves only in forwarding
mode; the `listener_*` half only when a DoT listener is configured.

`doh_*` (4 columns, ADR-058): `doh_listener_handshake_ok`,
`doh_listener_handshake_fail`, `doh_listener_queries`,
`doh_listener_conn_refused`. There is no upstream DoH, so there is no
`iterator_*` half. `doh_listener_handshake_fail` is **always 0**: the TLS
handshake completes inside async-http and its failures are not observable from
carbuncle (ADR-057).

Deliberately **not split by `reason`** — the counters answer "did this start
happening", the JSON log answers "why". Keeping the reason enum out of the
schema means a new reason never needs a new column.

`*_listener_queries` is the only correct denominator for
`*_listener_handshake_ok` when computing queries-per-connection.
`stats_hourly.total` must NOT be used: it counts every query on every transport
from every client.

Source, per-engine attribution and provisional volatility are all the same as
the `dnssec_*` columns (§4.7) — an in-memory per-hour tally, never SUM'd from
`queries_*`.

`queries_*` has **no `transport` column** and none was added: see ADR-051.

`adot_*` (6 columns, ADR-063): `adot_sent_encrypted`, `adot_sent_cleartext`,
`adot_handshake_ok`, `adot_handshake_fail`, `adot_probe_ok`, `adot_fallback`.
They count queries the resolver sent to authoritative servers (RFC 9539
opportunistic DoT), not client queries, and move only on the FiberEngine with
`upstream.adot` enabled. The `sent_*` pair counts writes to the wire; the share
encrypted is `adot_sent_encrypted / (adot_sent_encrypted + adot_sent_cleartext)`
and, like queries-per-connection, must not be computed against `total`. Same
source and volatility as the other counters above.

### 4.5 `stats_hourly.provisional`

| value | meaning                                                          |
|-------|------------------------------------------------------------------|
| `0`   | finalized: the hour has fully elapsed and the rollup is canonical |
| `1`   | provisional: the hour is still in progress; the writer Thread refreshes this row every 5 minutes (ADR-024) |

UI clients SHOULD render provisional rows visually distinct (e.g. striped) to make clear that the numbers may still change.

---

## 5. Indexes

Created alongside each `queries_*` partition:

| index name                          | columns                  | use case                                        |
|-------------------------------------|--------------------------|-------------------------------------------------|
| `idx_queries_YYYYMMDD_ts`           | `(ts DESC)`              | "show me the last N queries" timelines          |
| `idx_queries_YYYYMMDD_decision`     | `(decision, ts DESC)`    | "show me all blocked queries this hour"         |
| `idx_queries_YYYYMMDD_qname`        | `(qname)`                | per-name detail / "why was example.com blocked" |

`stats_hourly` is small enough (≤ 8760 rows/year) that the implicit PRIMARY KEY index suffices.

---

## 6. Backwards compatibility rules (contract v1)

A reader pinned to `contract_version = 1` MUST handle these without erroring:

1. **Unknown `meta` keys**: future versions may add keys (e.g. `resolver_version`, `schema_initialized_at`). Treat absent or unknown keys as `NULL`.
2. **Additional `queries_*` columns**: never remove a column from contract v1; new columns may be added at the end (use `ALTER TABLE` with a default). Readers MUST select the columns they need by name, not by ordinal.
3. **Additional enumeration values**: see §4. Treat unknown `decision` / `cache` / `dnssec_state` values as the conservative interpretation (e.g. count as `allow` for totals, do not count as blocked).
4. **Partition gaps**: if `telemetry.retention_days` shrinks, old partitions vanish silently. Readers MUST tolerate `queries_20260101` not existing while `queries_20260201` does.
5. **stats_hourly NULL columns**: `avg_latency_ms` and `p99_latency_ms` may be NULL for hours with zero queries or when the implementation hasn't filled them in (Phase 2 always leaves `p99_latency_ms` NULL — Phase 3 fills it).
6. **`engine` column / `stats_hourly_by_engine` (Phase 3, additive)**: the `engine` column on `queries_*` and the `stats_hourly_by_engine` table are additive — still contract v1. On a pre-engine DB the column is added via `ALTER TABLE ... ADD COLUMN engine TEXT NOT NULL DEFAULT 'ractor'`, backfilling every existing row to `ractor` (they all predate FiberEngine). Readers that don't care about the engine may ignore the column and the new table.
7. **`dnssec_*` columns (Phase 4, additive)**: the four `dnssec_secure` / `dnssec_insecure` / `dnssec_bogus` / `dnssec_indeterminate` columns on `stats_hourly` and `stats_hourly_by_engine` are additive — still contract v1. On a pre-Phase-4 DB each missing column is added via `ALTER TABLE ... ADD COLUMN <col> INTEGER NOT NULL DEFAULT 0`, backfilling existing hours to 0. Readers that don't care about DNSSEC may ignore them. See §4.7 for the in-memory-tally source and provisional-volatility caveat.

Breaking any of the above requires bumping `contract_version` and is OUT OF SCOPE for v1.

---

## 7. Maintenance operations

### Retention sweep

`TelemetryDB#drop_old_partitions(now)` issues `DROP TABLE IF EXISTS queries_YYYYMMDD` for every partition whose date is older than `now.utc - retention_days`. Triggered hourly by a Thread inside the TelemetryRactor (ADR-023), executed on the main thread (ADR-026).

### WAL files

WAL mode produces `<stats.db>-wal` and `<stats.db>-shm` sidecars. Both live in the same directory as `stats.db` and must be readable + writable by the resolver UID. Readers (carbuncle-web) MUST run with at least read access to all three.

### Backup

Use `sqlite3 stats.db ".backup /path/to/backup.db"` while the resolver is running; WAL mode + `.backup` produces a consistent snapshot without stopping the writer. Naive `cp` of `stats.db` alone risks losing rows still in the WAL.

---

## 8. Sample queries

```sql
-- last 100 blocked queries today (assume today is 2026-05-23)
SELECT ts, client, qname, qtype, decision
FROM   queries_20260523
WHERE  decision IN ('block_nxdomain', 'block_refused', 'block_null')
ORDER  BY ts DESC
LIMIT  100;

-- hourly block ratio over the last 24h
SELECT hour,
       blocked,
       total,
       CASE WHEN total > 0 THEN blocked * 100.0 / total ELSE NULL END AS block_pct
FROM   stats_hourly
WHERE  hour >= (strftime('%s','now') - 86400) * 1000
ORDER  BY hour DESC;
```
