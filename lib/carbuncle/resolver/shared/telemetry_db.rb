# frozen_string_literal: true

require "sqlite3"
require_relative "contract"

module Carbuncle
  module Resolver
    module Shared
      # Phase 2 spec §6.1 / ADR-026 — TelemetryDB
      #
      # SQLite-backed per-query log + hourly rollup + retention sweep.
      # **Must be instantiated on the main thread.** sqlite3 2.9.4 marks
      # `SQLite3::Database#open_v2` as Ractor-unsafe (P2-S1 spike), so any
      # attempt to construct this class from inside a sub-Ractor will raise
      # `Ractor::UnsafeError`. ADR-026 describes the relay design that keeps
      # the DB on the main thread while TelemetryRactor stays Ractor-side.
      #
      # Schema (contract v1): `meta`, `queries_YYYYMMDD` (daily UTC partition),
      # `stats_hourly`. DDL canonical source: `control/schema/v1.sql`.
      class TelemetryDB
        PRAGMAS = [
          "PRAGMA journal_mode = WAL",
          "PRAGMA synchronous = NORMAL",
          "PRAGMA cache_size = -64000",
          "PRAGMA mmap_size = 268435456",
          "PRAGMA temp_store = MEMORY"
        ].freeze

        # decision values that count as "blocked" in the stats_hourly rollup.
        # Names mirror Pure::Policy::Matcher's return symbols verbatim — see
        # control/schema/README.md §4.1 for the enum spec.
        BLOCKED_DECISIONS = %w[block_nxdomain block_refused block_null refused rate_limited].freeze

        # dnssec_state values rolled up into the stats_hourly dnssec_* columns.
        # Each maps to the column `dnssec_<value>`. The in-memory per-hour tally
        # (owned by the engine, fed by the listener) is keyed by these strings;
        # the rollup writes only these four and ignores any unknown state so a
        # future dnssec_state value is absorbed without a contract bump.
        DNSSEC_STATES = %w[secure insecure bogus indeterminate].freeze

        # DoT observability layer 2 (ADR-051). One column per layer-1 event,
        # `dot_<key>`, fed by the engine's in-memory per-hour tally exactly like
        # DNSSEC_STATES. Deliberately NOT split by `reason`: the counters answer
        # "did this start happening", the JSON events answer "why" — keeping the
        # reason enum out of the schema means a new reason never needs a column.
        # `iterator_*` only moves in forwarding mode; `listener_*` only when a
        # DoT listener is configured. Unknown keys are ignored by the rollup.
        # `listener_queries` is not an event but a per-query counter, and it is
        # the only correct denominator-mate for listener_handshake_ok: the
        # stats_hourly `total` column counts every query on every transport
        # (UDP/TCP/DoT) from every client, so total/handshakes is not a
        # queries-per-connection ratio at all. queries_* has no transport column
        # either, so the count has to be tallied here.
        DOT_EVENTS = %w[
          iterator_handshake_ok iterator_handshake_fail
          iterator_query_fail iterator_all_failed
          listener_handshake_ok listener_handshake_fail
          listener_queries listener_conn_refused
        ].freeze

        # Phase 5 DoH layer 2 (ADR-058). Same shape and same reasoning as
        # DOT_EVENTS, minus the iterator half: there is no upstream DoH, so
        # nothing would ever move those columns.
        DOH_EVENTS = %w[
          listener_handshake_ok listener_handshake_fail
          listener_queries listener_conn_refused
        ].freeze

        # Phase 5 ADoT (RFC 9539, ADoT spec §6.5). Same shape as DOT_EVENTS, but
        # these count upstream sends rather than mirror one event each:
        # sent_encrypted / sent_cleartext are writes to the wire (the encryption
        # rate is sent_encrypted / (sent_encrypted + sent_cleartext), derived by
        # readers), handshake_ok / handshake_fail every DoT connection attempt,
        # probe_ok a server newly found to speak DoT, fallback a query re-sent
        # over Do53 after DoT failed. Only the FiberEngine with upstream.adot on
        # moves them. dot_iterator_* is deliberately not reused: those mean
        # forwarding.
        ADOT_EVENTS = %w[
          sent_encrypted sent_cleartext
          handshake_ok handshake_fail
          probe_ok fallback
        ].freeze

        # cache values that count as "served from cache" in the rollup.
        CACHED_VALUES = %w[hit coalesced stale].freeze

        DEFAULT_RETENTION_DAYS = 30

        attr_reader :path, :retention_days

        def initialize(path:, retention_days: DEFAULT_RETENTION_DAYS)
          @path = path
          @retention_days = retention_days
          @db = SQLite3::Database.new(path)
          PRAGMAS.each { |sql| @db.execute(sql) }
          @created_partitions = Set.new
          ensure_meta!
          ensure_stats_hourly!
          ensure_stats_hourly_by_engine!
          migrate_dnssec_columns!("stats_hourly")
          migrate_dnssec_columns!("stats_hourly_by_engine")
          migrate_dot_columns!("stats_hourly")
          migrate_dot_columns!("stats_hourly_by_engine")
          migrate_doh_columns!("stats_hourly")
          migrate_doh_columns!("stats_hourly_by_engine")
          migrate_adot_columns!("stats_hourly")
          migrate_adot_columns!("stats_hourly_by_engine")
        end

        def close
          @db&.close
          @db = nil
        end

        # @param epoch_ms [Integer]
        # @return [String] e.g. "queries_20260523"
        def partition_name(epoch_ms)
          Time.at(epoch_ms / 1000.0).utc.strftime("queries_%Y%m%d")
        end

        # Insert one row into the daily partition determined by `row[:ts]`.
        # Creates the partition (with all three indexes) on first encounter.
        #
        # @param row [Hash] keys: ts, client, qname, qtype, decision, upstream,
        #                   cache, latency_ms, dnssec_state, rcode, engine
        def insert_query(row)
          table = partition_name(row[:ts])
          ensure_partition!(table)
          @db.execute(
            "INSERT INTO #{table} (ts, client, qname, qtype, decision, upstream, " \
              "cache, latency_ms, dnssec_state, rcode, engine) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [row[:ts], text(row[:client]), text(row[:qname]), row[:qtype], text(row[:decision]),
              text(row[:upstream]), text(row[:cache]), row[:latency_ms], text(row[:dnssec_state]),
              row[:rcode], text(row[:engine])]
          )
        end

        # Aggregate the queries_* partition(s) covering [hour_ms, hour_ms+1h)
        # into a single stats_hourly row.
        #
        # @param hour_ms [Integer] start of the hour in epoch ms (UTC)
        # @param provisional [Boolean] true = current in-progress hour (5-min
        #   refresh, ADR-024); false = finalized rollup of a closed hour
        # @param extra_total [Integer] number of `allow`-decision queries that
        #   were *not* inserted into queries_* under `query_log=blocked_only`.
        #   Added to the COUNT(*) of the partition so stats_hourly.total stays
        #   accurate regardless of policy. Pass 0 under `query_log=full`.
        # @param engine [String] the current engine name ("ractor" / "fiber").
        #   Required. Used to attribute `extra_total` to the right engine in the
        #   per-engine breakdown (stats_hourly_by_engine).
        # @param extra_dnssec [Hash{String=>Integer}] per-dnssec_state counts for
        #   this hour, sourced from the engine's in-memory tally (NOT the
        #   partition — see ADR-041). Keys are dnssec_state strings; only the four
        #   in DNSSEC_STATES are written to columns, unknown keys are ignored and
        #   missing keys default to 0. Pass {} when DNSSEC is disabled.
        # @param extra_dot [Hash{String=>Integer}] per-DOT_EVENTS counts for this
        #   hour from the engine's in-memory tally (ADR-051). Same contract as
        #   extra_dnssec: never derived from the partition, unknown keys ignored,
        #   missing keys default to 0. Pass {} when no DoT path is in use.
        # @param extra_doh [Hash{String=>Integer}] per-DOH_EVENTS counts, same
        #   contract again (ADR-058).
        # @param extra_adot [Hash{String=>Integer}] per-ADOT_EVENTS counts, same
        #   contract (ADoT spec §6.5).
        # extra_total / extra_cached / extra_latency_sum_ms are the allow rows
        # query_log: blocked_only kept out of queries_* (Phase 6 spec F-1 /
        # R-33), tallied in memory by the engine like extra_dnssec (ADR-041).
        def rollup_hour(hour_ms, engine:, provisional: false, extra_total: 0, extra_cached: 0, extra_latency_sum_ms: 0, extra_dnssec: {}, extra_dot: {}, extra_doh: {}, extra_adot: {})
          table = partition_name(hour_ms)
          ensure_partition!(table)
          binds = BLOCKED_DECISIONS + CACHED_VALUES + [hour_ms, hour_ms + 3_600_000]
          row = @db.execute(<<~SQL, binds).first
            SELECT COUNT(*) AS c,
                   SUM(CASE WHEN decision IN (#{BLOCKED_DECISIONS.map { "?" }.join(",")}) THEN 1 ELSE 0 END) AS blocked,
                   SUM(CASE WHEN cache    IN (#{CACHED_VALUES.map { "?" }.join(",")}) THEN 1 ELSE 0 END) AS cached,
                   SUM(latency_ms) AS latency_sum_ms
            FROM #{table}
            WHERE ts >= ? AND ts < ?
          SQL
          # SQLite returns nil cells for empty sets; coerce.
          partition_total = (row && row[0]) || 0
          blocked = (row && row[1]) || 0
          cached = ((row && row[2]) || 0) + extra_cached
          total = partition_total + extra_total
          avg_latency_ms = average_latency((row && row[3]) || 0, extra_latency_sum_ms, total)
          dnssec = DNSSEC_STATES.map { |s| extra_dnssec[s] || 0 }
          dot = DOT_EVENTS.map { |e| extra_dot[e] || 0 }
          doh = DOH_EVENTS.map { |e| extra_doh[e] || 0 }
          adot = ADOT_EVENTS.map { |e| extra_adot[e] || 0 }

          @db.execute(<<~SQL, [hour_ms, total, blocked, cached, avg_latency_ms, nil, provisional ? 1 : 0, *dnssec, *dot, *doh, *adot])
            INSERT INTO stats_hourly
              (hour, total, blocked, cached, avg_latency_ms, p99_latency_ms, provisional,
               dnssec_secure, dnssec_insecure, dnssec_bogus, dnssec_indeterminate,
               #{DOT_EVENTS.map { |e| "dot_#{e}" }.join(", ")},
               #{DOH_EVENTS.map { |e| "doh_#{e}" }.join(", ")},
               #{ADOT_EVENTS.map { |e| "adot_#{e}" }.join(", ")})
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, #{DOT_EVENTS.map { "?" }.join(", ")}, #{DOH_EVENTS.map { "?" }.join(", ")}, #{ADOT_EVENTS.map { "?" }.join(", ")})
            ON CONFLICT(hour) DO UPDATE SET
              total                = excluded.total,
              blocked              = excluded.blocked,
              cached               = excluded.cached,
              avg_latency_ms       = excluded.avg_latency_ms,
              p99_latency_ms       = excluded.p99_latency_ms,
              provisional          = excluded.provisional,
              dnssec_secure        = excluded.dnssec_secure,
              dnssec_insecure      = excluded.dnssec_insecure,
              dnssec_bogus         = excluded.dnssec_bogus,
              dnssec_indeterminate = excluded.dnssec_indeterminate,
              #{DOT_EVENTS.map { |e| "dot_#{e} = excluded.dot_#{e}" }.join(",\n              ")},
              #{DOH_EVENTS.map { |e| "doh_#{e} = excluded.doh_#{e}" }.join(",\n              ")},
              #{ADOT_EVENTS.map { |e| "adot_#{e} = excluded.adot_#{e}" }.join(",\n              ")}
          SQL

          rollup_hour_by_engine(table, hour_ms, provisional, extra_total, engine, extra_dnssec, extra_dot, extra_doh, extra_adot,
            extra_cached: extra_cached, extra_latency_sum_ms: extra_latency_sum_ms)
        end

        # Mean over every query of the hour, recorded or tallied; nil for none.
        def average_latency(partition_sum, extra_sum, total)
          return nil if total.zero?
          (partition_sum + extra_sum).to_f / total
        end

        # Per-engine breakdown of the same hour window into stats_hourly_by_engine.
        # Groups the partition by `engine`, then attributes `extra_total` (the
        # blocked_only allow count, which is not in queries_*) to the *current*
        # engine's row — exact for a single-engine run, an approximation only if
        # engines were switched within this wall-clock hour.
        def rollup_hour_by_engine(table, hour_ms, provisional, extra_total, current_engine, extra_dnssec = {}, extra_dot = {}, extra_doh = {}, extra_adot = {}, extra_cached: 0, extra_latency_sum_ms: 0)
          binds = BLOCKED_DECISIONS + CACHED_VALUES + [hour_ms, hour_ms + 3_600_000]
          agg = {}
          @db.execute(<<~SQL, binds).each do |eng, c, blocked, cached, latency_sum_ms|
            SELECT engine,
                   COUNT(*) AS c,
                   SUM(CASE WHEN decision IN (#{BLOCKED_DECISIONS.map { "?" }.join(",")}) THEN 1 ELSE 0 END) AS blocked,
                   SUM(CASE WHEN cache    IN (#{CACHED_VALUES.map { "?" }.join(",")}) THEN 1 ELSE 0 END) AS cached,
                   SUM(latency_ms) AS latency_sum_ms
            FROM #{table}
            WHERE ts >= ? AND ts < ?
            GROUP BY engine
          SQL
            agg[eng] = {total: c || 0, blocked: blocked || 0, cached: cached || 0, latency_sum: latency_sum_ms || 0}
          end

          # extra_total and the whole dnssec tally belong to the current engine,
          # even if it has no rows in queries_* this hour (blocked_only: it served
          # only allows). dnssec is never summed from the partition (ADR-041), so
          # other engines' rows get zero dnssec.
          cur = (agg[current_engine] ||= {total: 0, blocked: 0, cached: 0, latency_sum: 0})
          cur[:total] += extra_total
          cur[:cached] += extra_cached
          cur[:latency_sum] += extra_latency_sum_ms
          cur[:dnssec] = DNSSEC_STATES.map { |s| extra_dnssec[s] || 0 }
          cur[:dot] = DOT_EVENTS.map { |e| extra_dot[e] || 0 }
          cur[:doh] = DOH_EVENTS.map { |e| extra_doh[e] || 0 }
          cur[:adot] = ADOT_EVENTS.map { |e| extra_adot[e] || 0 }

          agg.each do |eng, a|
            dnssec = a[:dnssec] || [0, 0, 0, 0]
            dot = a[:dot] || Array.new(DOT_EVENTS.size, 0)
            doh = a[:doh] || Array.new(DOH_EVENTS.size, 0)
            adot = a[:adot] || Array.new(ADOT_EVENTS.size, 0)
            avg = average_latency(a[:latency_sum], 0, a[:total])
            @db.execute(<<~SQL, [hour_ms, eng, a[:total], a[:blocked], a[:cached], avg, nil, provisional ? 1 : 0, *dnssec, *dot, *doh, *adot])
              INSERT INTO stats_hourly_by_engine
                (hour, engine, total, blocked, cached, avg_latency_ms, p99_latency_ms, provisional,
                 dnssec_secure, dnssec_insecure, dnssec_bogus, dnssec_indeterminate,
                 #{DOT_EVENTS.map { |e| "dot_#{e}" }.join(", ")},
                 #{DOH_EVENTS.map { |e| "doh_#{e}" }.join(", ")},
                 #{ADOT_EVENTS.map { |e| "adot_#{e}" }.join(", ")})
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, #{DOT_EVENTS.map { "?" }.join(", ")}, #{DOH_EVENTS.map { "?" }.join(", ")}, #{ADOT_EVENTS.map { "?" }.join(", ")})
              ON CONFLICT(hour, engine) DO UPDATE SET
                total                = excluded.total,
                blocked              = excluded.blocked,
                cached               = excluded.cached,
                avg_latency_ms       = excluded.avg_latency_ms,
                p99_latency_ms       = excluded.p99_latency_ms,
                provisional          = excluded.provisional,
                dnssec_secure        = excluded.dnssec_secure,
                dnssec_insecure      = excluded.dnssec_insecure,
                dnssec_bogus         = excluded.dnssec_bogus,
                dnssec_indeterminate = excluded.dnssec_indeterminate,
                #{DOT_EVENTS.map { |e| "dot_#{e} = excluded.dot_#{e}" }.join(",\n                ")},
                #{DOH_EVENTS.map { |e| "doh_#{e} = excluded.doh_#{e}" }.join(",\n                ")},
                #{ADOT_EVENTS.map { |e| "adot_#{e} = excluded.adot_#{e}" }.join(",\n                ")}
            SQL
          end
        end

        # Phase 3 follow-up — finalize closed hours that are still marked
        # provisional. Flips `provisional = 0` in place (no re-aggregation) for
        # every row older than the current hour in both stats_hourly and
        # stats_hourly_by_engine. In-place because the backlog can include hours
        # whose queries_* partition was already retention-dropped; re-aggregating
        # those would create an empty partition and overwrite the row with zeros.
        # The aggregate values (the last per-minute provisional rollup) are kept.
        #
        # @param now [Time]
        # @return [Integer] number of rows flipped across both tables
        def finalize_stale_provisional(now)
          cur_hour_ms = (now.utc.to_i / 3600) * 3600 * 1000
          n = 0
          @db.execute("UPDATE stats_hourly SET provisional = 0 WHERE provisional = 1 AND hour < ?", [cur_hour_ms])
          n += @db.changes
          @db.execute("UPDATE stats_hourly_by_engine SET provisional = 0 WHERE provisional = 1 AND hour < ?", [cur_hour_ms])
          n += @db.changes
          n
        end

        # Pure decision for a rollup ticker tick: given the last hour it rolled
        # and the current time, return the list of actions to enqueue. On an
        # hour rollover it finalizes the just-closed hour (re-aggregate,
        # provisional=false), sweeps any older stragglers, then refreshes the
        # current hour; otherwise it just refreshes the current hour.
        #
        # Extracted as a pure class method so the timer Thread itself (which
        # sleeps 60s) need not be tested.
        #
        # Add one blocked_only-skipped row to a per-hour tally (Phase 6 spec F-1).
        # Shared by the Fiber writer Thread and the TelemetryRactor, which each
        # own their tally.
        def self.tally_skipped(tally, hour_ms, cached, latency_ms)
          t = (tally[hour_ms] ||= {total: 0, cached: 0, latency_sum_ms: 0.0})
          t[:total] += 1
          t[:cached] += 1 if cached
          t[:latency_sum_ms] += latency_ms.to_f
          t
        end

        # @param last_hour_ms [Integer, nil] hour last rolled, or nil on first tick
        # @param now_ms [Integer] current epoch ms
        # @return [Array] each element is [:rollup, hour_ms, provisional_bool] or [:finalize_sweep]
        def self.tick_rollups(last_hour_ms, now_ms)
          cur = now_ms - (now_ms % 3_600_000)
          actions = []
          if last_hour_ms && last_hour_ms != cur
            actions << [:rollup, last_hour_ms, false]
            actions << [:finalize_sweep]
          end
          actions << [:rollup, cur, true]
          actions
        end

        # DROP TABLE for any queries_* partition whose date is older than
        # `now - retention_days`. Idempotent.
        #
        # @param now [Time]
        # @return [Array<String>] dropped table names
        def drop_old_partitions(now)
          cutoff = (now.utc - (retention_days * 86_400)).strftime("%Y%m%d")
          dropped = []
          partition_tables.each do |table|
            date = table.sub(/^queries_/, "")
            next unless date.match?(/\A\d{8}\z/)
            if date < cutoff
              @db.execute("DROP TABLE IF EXISTS #{table}")
              @created_partitions.delete(table)
              dropped << table
            end
          end
          dropped
        end

        def update_retention(days)
          @retention_days = days
        end

        def meta_get(key)
          row = @db.execute("SELECT value FROM meta WHERE key = ?", [key]).first
          row && row[0]
        end

        def meta_set(key, value)
          @db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", [key, value])
        end

        # Convenience for tests: list current partition table names.
        def partition_tables
          @db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'queries_%'")
            .map { |r| r[0] }
        end

        private

        # The sqlite3 gem binds a BINARY (ASCII-8BIT) String as a BLOB, and
        # the client address (`recvfrom`, `peeraddr`, `Addrinfo#ip_address`)
        # and the decoded qname both arrive BINARY. A BLOB never compares equal
        # to a TEXT literal, so `WHERE client = '192.0.2.1'` matched nothing,
        # and GROUP BY splits a BLOB and a TEXT of the same bytes. Rebadge the
        # bytes as UTF-8 so they bind as TEXT, as `control/schema/v1.sql`
        # declares; the bytes themselves are kept.
        def text(value)
          return value unless value.is_a?(String) && value.encoding == Encoding::BINARY
          value.dup.force_encoding(Encoding::UTF_8)
        end

        def ensure_meta!
          @db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
          @db.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)",
            ["contract_version", Contract::VERSION.to_s]
          )
        end

        def ensure_stats_hourly!
          @db.execute(<<~SQL)
            CREATE TABLE IF NOT EXISTS stats_hourly (
              hour            INTEGER PRIMARY KEY,
              total           INTEGER NOT NULL DEFAULT 0,
              blocked         INTEGER NOT NULL DEFAULT 0,
              cached          INTEGER NOT NULL DEFAULT 0,
              avg_latency_ms  REAL,
              p99_latency_ms  REAL,
              provisional     INTEGER NOT NULL DEFAULT 0,
              dnssec_secure        INTEGER NOT NULL DEFAULT 0,
              dnssec_insecure      INTEGER NOT NULL DEFAULT 0,
              dnssec_bogus         INTEGER NOT NULL DEFAULT 0,
              dnssec_indeterminate INTEGER NOT NULL DEFAULT 0
            )
          SQL
        end

        # Phase 3 — per-engine hourly rollup (additive, contract v1). Never
        # deleted (like stats_hourly; hour×engine stays small).
        def ensure_stats_hourly_by_engine!
          @db.execute(<<~SQL)
            CREATE TABLE IF NOT EXISTS stats_hourly_by_engine (
              hour            INTEGER NOT NULL,
              engine          TEXT    NOT NULL,
              total           INTEGER NOT NULL DEFAULT 0,
              blocked         INTEGER NOT NULL DEFAULT 0,
              cached          INTEGER NOT NULL DEFAULT 0,
              avg_latency_ms  REAL,
              p99_latency_ms  REAL,
              provisional     INTEGER NOT NULL DEFAULT 0,
              dnssec_secure        INTEGER NOT NULL DEFAULT 0,
              dnssec_insecure      INTEGER NOT NULL DEFAULT 0,
              dnssec_bogus         INTEGER NOT NULL DEFAULT 0,
              dnssec_indeterminate INTEGER NOT NULL DEFAULT 0,
              PRIMARY KEY (hour, engine)
            )
          SQL
        end

        def ensure_partition!(table)
          return if @created_partitions.include?(table)
          @db.execute(<<~SQL)
            CREATE TABLE IF NOT EXISTS #{table} (
              ts           INTEGER NOT NULL,
              client       TEXT NOT NULL,
              qname        TEXT NOT NULL,
              qtype        INTEGER NOT NULL,
              decision     TEXT NOT NULL,
              upstream     TEXT,
              cache        TEXT NOT NULL,
              latency_ms   REAL NOT NULL,
              dnssec_state TEXT,
              rcode        INTEGER NOT NULL,
              engine       TEXT NOT NULL
            )
          SQL
          migrate_engine_column!(table)
          @db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_ts ON #{table}(ts DESC)")
          @db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_decision ON #{table}(decision, ts DESC)")
          @db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_qname ON #{table}(qname)")
          @created_partitions << table
        end

        # Phase 3 — migrate a pre-engine partition. Before the `engine` column
        # existed, every recorded query came from the RactorEngine (FiberEngine
        # did not yet exist), so existing rows are backfilled to 'ractor'.
        # `ADD COLUMN ... NOT NULL DEFAULT 'ractor'` does the column add +
        # backfill + NOT NULL guarantee in one statement (SQLite cannot add a
        # NOT NULL constraint to an existing column without a table rebuild).
        # Runs once per process per partition (gated by ensure_partition!'s
        # @created_partitions cache).
        def migrate_engine_column!(table)
          has_engine = @db.execute("PRAGMA table_info(#{table})").any? { |col| col[1] == "engine" }
          if has_engine
            # Defensive: an earlier build may have left a nullable engine column.
            @db.execute("UPDATE #{table} SET engine = 'ractor' WHERE engine IS NULL")
          else
            @db.execute("ALTER TABLE #{table} ADD COLUMN engine TEXT NOT NULL DEFAULT 'ractor'")
          end
        end

        # Add the four dnssec_* aggregate columns to a pre-existing stats table
        # (additive, still contract v1 — ADR-041). Each missing column is added
        # via `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT 0`, which backfills
        # existing rows to 0 in one statement. Idempotent: present columns are
        # skipped. Run once per process for each of stats_hourly /
        # stats_hourly_by_engine from initialize.
        def migrate_dnssec_columns!(table)
          existing = @db.execute("PRAGMA table_info(#{table})").map { |col| col[1] }
          DNSSEC_STATES.each do |state|
            column = "dnssec_#{state}"
            next if existing.include?(column)
            @db.execute("ALTER TABLE #{table} ADD COLUMN #{column} INTEGER NOT NULL DEFAULT 0")
          end
        end

        # Same additive shape for the six dot_* columns (ADR-051), still
        # contract v1: a reader that selects by name never sees them.
        def migrate_dot_columns!(table)
          existing = @db.execute("PRAGMA table_info(#{table})").map { |col| col[1] }
          DOT_EVENTS.each do |event|
            column = "dot_#{event}"
            next if existing.include?(column)
            @db.execute("ALTER TABLE #{table} ADD COLUMN #{column} INTEGER NOT NULL DEFAULT 0")
          end
        end

        # And the same again for doh_* (ADR-058).
        def migrate_doh_columns!(table)
          existing = @db.execute("PRAGMA table_info(#{table})").map { |col| col[1] }
          DOH_EVENTS.each do |event|
            column = "doh_#{event}"
            next if existing.include?(column)
            @db.execute("ALTER TABLE #{table} ADD COLUMN #{column} INTEGER NOT NULL DEFAULT 0")
          end
        end

        # And for adot_* (ADoT spec §6.5).
        def migrate_adot_columns!(table)
          existing = @db.execute("PRAGMA table_info(#{table})").map { |col| col[1] }
          ADOT_EVENTS.each do |event|
            column = "adot_#{event}"
            next if existing.include?(column)
            @db.execute("ALTER TABLE #{table} ADD COLUMN #{column} INTEGER NOT NULL DEFAULT 0")
          end
        end
      end
    end
  end
end
