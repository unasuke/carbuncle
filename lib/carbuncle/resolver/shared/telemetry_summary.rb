# frozen_string_literal: true

require "sqlite3"
require "json"
require "time"
require "optparse"
require_relative "contract"
require_relative "telemetry_db"

module Carbuncle
  module Resolver
    module Shared
      # Read-only telemetry summariser backing `carbuncle-telemetry`.
      #
      # Unlike `TelemetryDB` (which opens RW and creates tables as a side effect),
      # this opens the SQLite file with `mode=ro` so it never disturbs a running
      # resolver. Missing tables/partitions are tolerated: an empty DB yields a
      # zero summary rather than crashing.
      #
      # All aggregation is over UTC hour buckets; the CLI converts hour timestamps
      # to local time for display. The window covered by `#summary` is the `hours`
      # most recent buckets up to and including the current (provisional) hour.
      class TelemetrySummary
        HOUR_MS = 3_600_000

        # Column suffixes for the DoT layer-2 counters, from the writer side so
        # the two never drift (ADR-051).
        DOT_EVENTS = Carbuncle::Resolver::Shared::TelemetryDB::DOT_EVENTS
        DOH_EVENTS = Carbuncle::Resolver::Shared::TelemetryDB::DOH_EVENTS
        ADOT_EVENTS = Carbuncle::Resolver::Shared::TelemetryDB::ADOT_EVENTS

        attr_reader :path

        def initialize(path:)
          @path = path
          @db = SQLite3::Database.new(
            "file:#{path}?mode=ro",
            flags: SQLite3::Constants::Open::READONLY | SQLite3::Constants::Open::URI
          )
        end

        def close
          @db&.close
          @db = nil
        end

        # @param hours [Integer] number of trailing hour buckets to cover (>= 1)
        # @param top [Integer] number of top blocked qnames to return (>= 1)
        # @return [Hash] summary structure consumed by the formatters
        def summary(hours:, top:)
          now_s = Time.now.utc.to_i
          h_ms = (now_s - (now_s % 3600)) * 1000
          from_ms = h_ms - ((hours - 1) * HOUR_MS)
          to_ms = h_ms + HOUR_MS

          rows = stats_hourly_rows(from_ms, to_ms)
          by_hour = rows.to_h { |r| [r[:hour_ms], r] }

          {
            meta: {
              contract_version: contract_version,
              db: @path,
              hours: hours,
              top: top,
              generated_at: Time.now.utc.iso8601
            },
            period: period_stats(rows, from_ms, to_ms),
            hourly: hourly_rows(by_hour, from_ms, to_ms),
            by_engine: by_engine_rows(from_ms, to_ms),
            top_blocked: top_blocked(from_ms, to_ms, top),
            db_size: db_size
          }
        end

        private

        # ---------- stats_hourly (period + per-hour) ----------

        def stats_hourly_rows(from_ms, to_ms)
          return [] unless table_exists?("stats_hourly")
          # We open read-only, so a DB that predates ADR-051 cannot be migrated
          # here — select the columns only when they exist and report zeros
          # otherwise, the same tolerance table_exists? gives older schemas.
          has_dot = dot_columns?("stats_hourly")
          has_doh = doh_columns?("stats_hourly")
          has_adot = adot_columns?("stats_hourly")
          dot_select = has_dot ? ", " + DOT_EVENTS.map { |e| "dot_#{e}" }.join(", ") : ""
          doh_select = has_doh ? ", " + DOH_EVENTS.map { |e| "doh_#{e}" }.join(", ") : ""
          adot_select = has_adot ? ", " + ADOT_EVENTS.map { |e| "adot_#{e}" }.join(", ") : ""
          dot_width = has_dot ? DOT_EVENTS.size : 0
          doh_width = has_doh ? DOH_EVENTS.size : 0
          @db.execute(<<~SQL, [from_ms, to_ms]).map do |hour, total, blocked, cached, avg, provisional, secure, insecure, bogus, indeterminate, *tail|
            SELECT hour, total, blocked, cached, avg_latency_ms, provisional,
                   dnssec_secure, dnssec_insecure, dnssec_bogus, dnssec_indeterminate#{dot_select}#{doh_select}#{adot_select}
            FROM stats_hourly
            WHERE hour >= ? AND hour < ?
            ORDER BY hour ASC
          SQL
            dot = tail.first(dot_width)
            doh = tail.drop(dot_width).first(doh_width)
            adot = tail.drop(dot_width + doh_width)
            {
              hour_ms: hour,
              total: total || 0,
              blocked: blocked || 0,
              cached: cached || 0,
              avg_latency_ms: avg,
              provisional: provisional == 1,
              **dnssec_fields(secure, insecure, bogus, indeterminate),
              **dot_fields(dot),
              **doh_fields(doh),
              **adot_fields(adot)
            }
          end
        end

        # adot_* fields plus the two derived numbers (ADoT spec §6.5):
        # adot_encrypted_pct, the share of upstream sends that went out over DoT
        # (the headline number, RFC 9539 §6.2), and queries_per_adot_conn. Both
        # come from the ADoT tally only; `total` counts client queries and must
        # not be mixed in. nil when there is nothing to divide by.
        def adot_fields(values)
          counts = ADOT_EVENTS.each_with_index.to_h { |e, i| [:"adot_#{e}", values[i] || 0] }
          sent = counts[:adot_sent_encrypted] + counts[:adot_sent_cleartext]
          conns = counts[:adot_handshake_ok]
          counts[:adot_encrypted_pct] = sent.zero? ? nil : counts[:adot_sent_encrypted] * 100.0 / sent
          counts[:queries_per_adot_conn] = conns.zero? ? nil : counts[:adot_sent_encrypted].to_f / conns
          counts
        end

        # doh_* counterpart of dot_fields (ADR-058). Same derived ratio, same
        # reason it cannot come from `total`.
        def doh_fields(values)
          counts = DOH_EVENTS.each_with_index.to_h { |e, i| [:"doh_#{e}", values[i] || 0] }
          conns = counts[:doh_listener_handshake_ok]
          counts[:queries_per_doh_conn] = conns.zero? ? nil : counts[:doh_listener_queries].to_f / conns
          counts
        end

        # Flat dot_* fields plus one derived number: queries_per_dot_conn, the
        # direct readout of ADR-049 — one query per connection reads as ~1.0,
        # healthy reuse well above it. nil when no DoT handshake happened.
        #
        # Both sides come from the DoT tally. The stats_hourly `total` column
        # must NOT be used here: it counts every query on every transport from
        # every client, so against a DoT-only handshake count it produces a
        # meaningless ratio (a production run showed 32259 queries/conn from
        # 3 handshakes because ~96k UDP queries were in the numerator).
        def dot_fields(values)
          counts = DOT_EVENTS.each_with_index.to_h { |e, i| [:"dot_#{e}", values[i] || 0] }
          conns = counts[:dot_listener_handshake_ok]
          counts[:queries_per_dot_conn] = conns.zero? ? nil : counts[:dot_listener_queries].to_f / conns
          counts
        end

        # Build the flat dnssec_* fields (four counts + evaluated + secure_pct)
        # shared by per-hour rows and per-engine rows. evaluated is the sum of all
        # four states (indeterminate included — ADR-041); secure_pct is nil when
        # nothing was evaluated.
        def dnssec_fields(secure, insecure, bogus, indeterminate)
          secure ||= 0
          insecure ||= 0
          bogus ||= 0
          indeterminate ||= 0
          evaluated = secure + insecure + bogus + indeterminate
          {
            dnssec_secure: secure,
            dnssec_insecure: insecure,
            dnssec_bogus: bogus,
            dnssec_indeterminate: indeterminate,
            dnssec_evaluated: evaluated,
            dnssec_secure_pct: evaluated.zero? ? nil : secure * 100.0 / evaluated
          }
        end

        def period_stats(rows, from_ms, to_ms)
          total = rows.sum { |r| r[:total] }
          blocked = rows.sum { |r| r[:blocked] }
          cached = rows.sum { |r| r[:cached] }

          weighted_num = 0.0
          weighted_den = 0
          rows.each do |r|
            next if r[:avg_latency_ms].nil?
            weighted_num += r[:avg_latency_ms] * r[:total]
            weighted_den += r[:total]
          end
          avg_latency = weighted_den.zero? ? nil : weighted_num / weighted_den

          {
            from_ms: from_ms,
            to_ms: to_ms,
            total: total,
            blocked: blocked,
            cached: cached,
            block_pct: total.zero? ? nil : blocked * 100.0 / total,
            cache_pct: total.zero? ? nil : cached * 100.0 / total,
            avg_latency_ms: total.zero? ? nil : avg_latency,
            dnssec: dnssec_fields(
              rows.sum { |r| r[:dnssec_secure] },
              rows.sum { |r| r[:dnssec_insecure] },
              rows.sum { |r| r[:dnssec_bogus] },
              rows.sum { |r| r[:dnssec_indeterminate] }
            ),
            dot: dot_fields(DOT_EVENTS.map { |e| rows.sum { |r| r[:"dot_#{e}"] } }),
            doh: doh_fields(DOH_EVENTS.map { |e| rows.sum { |r| r[:"doh_#{e}"] } }),
            adot: adot_fields(ADOT_EVENTS.map { |e| rows.sum { |r| r[:"adot_#{e}"] } })
          }
        end

        # Emit every bucket in the window, zero-filling hours with no stats row.
        def hourly_rows(by_hour, from_ms, to_ms)
          buckets = []
          hour = from_ms
          while hour < to_ms
            buckets << (by_hour[hour] || {
              hour_ms: hour, total: 0, blocked: 0, cached: 0,
              avg_latency_ms: nil, provisional: false,
              **dnssec_fields(0, 0, 0, 0),
              **dot_fields([]),
              **doh_fields([]),
              **adot_fields([])
            })
            hour += HOUR_MS
          end
          buckets
        end

        # ---------- per-engine breakdown (stats_hourly_by_engine) ----------

        # Period-level totals per engine, summed over the window. Tolerates a
        # pre-feature DB (table absent) by returning []. Sorted by engine name.
        def by_engine_rows(from_ms, to_ms)
          return [] unless table_exists?("stats_hourly_by_engine")
          has_dot = dot_columns?("stats_hourly_by_engine")
          has_doh = doh_columns?("stats_hourly_by_engine")
          has_adot = adot_columns?("stats_hourly_by_engine")
          dot_select = has_dot ? ", " + DOT_EVENTS.map { |e| "SUM(dot_#{e}) AS dot_#{e}" }.join(", ") : ""
          doh_select = has_doh ? ", " + DOH_EVENTS.map { |e| "SUM(doh_#{e}) AS doh_#{e}" }.join(", ") : ""
          adot_select = has_adot ? ", " + ADOT_EVENTS.map { |e| "SUM(adot_#{e}) AS adot_#{e}" }.join(", ") : ""
          dot_width = has_dot ? DOT_EVENTS.size : 0
          doh_width = has_doh ? DOH_EVENTS.size : 0
          @db.execute(<<~SQL, [from_ms, to_ms]).map do |engine, total, blocked, cached, secure, insecure, bogus, indeterminate, *tail|
            SELECT engine, SUM(total) AS total, SUM(blocked) AS blocked, SUM(cached) AS cached,
                   SUM(dnssec_secure) AS dnssec_secure, SUM(dnssec_insecure) AS dnssec_insecure,
                   SUM(dnssec_bogus) AS dnssec_bogus, SUM(dnssec_indeterminate) AS dnssec_indeterminate#{dot_select}#{doh_select}#{adot_select}
            FROM stats_hourly_by_engine
            WHERE hour >= ? AND hour < ?
            GROUP BY engine
            ORDER BY engine ASC
          SQL
            dot = tail.first(dot_width)
            doh = tail.drop(dot_width).first(doh_width)
            adot = tail.drop(dot_width + doh_width)
            total ||= 0
            blocked ||= 0
            cached ||= 0
            {
              engine: engine,
              total: total,
              blocked: blocked,
              cached: cached,
              block_pct: total.zero? ? nil : blocked * 100.0 / total,
              **dnssec_fields(secure, insecure, bogus, indeterminate),
              **dot_fields(dot),
              **doh_fields(doh),
              **adot_fields(adot)
            }
          end
        end

        # ---------- top blocked (queries_* partitions) ----------

        def top_blocked(from_ms, to_ms, top)
          parts = partition_tables_in_range(from_ms, to_ms)
          return [] if parts.empty?

          decisions_ph = TelemetryDB::BLOCKED_DECISIONS.map { "?" }.join(",")
          # CAST: rows written before TelemetryDB#text hold qname as a BLOB,
          # which GROUP BY would count apart from the same name as TEXT.
          subqueries = parts.map do |t|
            "SELECT CAST(qname AS TEXT) AS qname FROM #{t} " \
              "WHERE ts >= ? AND ts < ? AND decision IN (#{decisions_ph})"
          end
          sql = "SELECT qname, COUNT(*) AS c FROM (#{subqueries.join(" UNION ALL ")}) " \
            "GROUP BY qname ORDER BY c DESC, qname ASC LIMIT ?"

          binds = []
          parts.each { binds.concat([from_ms, to_ms, *TelemetryDB::BLOCKED_DECISIONS]) }
          binds << top

          @db.execute(sql, binds).map { |qname, count| {qname: qname, count: count} }
        end

        # queries_YYYYMMDD partitions whose UTC date falls within the window.
        def partition_tables_in_range(from_ms, to_ms)
          from_date = Time.at(from_ms / 1000.0).utc.strftime("%Y%m%d")
          to_date = Time.at((to_ms - 1) / 1000.0).utc.strftime("%Y%m%d")
          @db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'queries_%'")
            .map { |r| r[0] }
            .select do |name|
              m = name.match(/\Aqueries_(\d{8})\z/)
              m && m[1] >= from_date && m[1] <= to_date
            end
        end

        # ---------- meta / db size ----------

        def contract_version
          return nil unless table_exists?("meta")
          row = @db.execute("SELECT value FROM meta WHERE key = ?", ["contract_version"]).first
          return nil unless row && row[0]
          Integer(row[0], exception: false) || row[0]
        end

        def db_size
          db_bytes = File.size?(@path) || 0
          wal_path = "#{@path}-wal"
          wal_bytes = File.size?(wal_path) || 0
          {db_bytes: db_bytes, wal_bytes: wal_bytes, total_bytes: db_bytes + wal_bytes}
        end

        def table_exists?(name)
          !@db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", [name]).empty?
        end

        # Memoised per table: does this DB carry the ADR-051 dot_* columns?
        def dot_columns?(table)
          @dot_columns ||= {}
          return @dot_columns[table] if @dot_columns.key?(table)
          cols = @db.execute("PRAGMA table_info(#{table})").map { |c| c[1] }
          @dot_columns[table] = cols.include?("dot_#{DOT_EVENTS.first}")
        end

        # Same for the ADR-058 doh_* columns.
        def doh_columns?(table)
          @doh_columns ||= {}
          return @doh_columns[table] if @doh_columns.key?(table)
          cols = @db.execute("PRAGMA table_info(#{table})").map { |c| c[1] }
          @doh_columns[table] = cols.include?("doh_#{DOH_EVENTS.first}")
        end

        # And for the adot_* columns (ADoT spec §6.5).
        def adot_columns?(table)
          @adot_columns ||= {}
          return @adot_columns[table] if @adot_columns.key?(table)
          cols = @db.execute("PRAGMA table_info(#{table})").map { |c| c[1] }
          @adot_columns[table] = cols.include?("adot_#{ADOT_EVENTS.first}")
        end

        # ================= CLI =================

        class << self
          # @return [Integer] exit status
          def run(argv, out: $stdout, err: $stderr)
            options = parse(argv, err: err)
            return 0 if options.nil?

            unless File.exist?(options.db)
              err.puts "carbuncle-telemetry: telemetry DB not found: #{options.db} " \
                "(--db で指定 / mode=ro 権限を確認)"
              return 2
            end

            summary = new(path: options.db)
            begin
              data = summary.summary(hours: options.hours, top: options.top)
            ensure
              summary.close
            end

            cv = data[:meta][:contract_version]
            if cv && cv != Contract::VERSION
              err.puts "carbuncle-telemetry: warning: contract_version #{cv} != " \
                "expected #{Contract::VERSION}; schema may be incompatible"
            end

            out.puts(options.json ? format_json(data) : format_text(data))
            0
          rescue SQLite3::Exception => e
            err.puts "carbuncle-telemetry: SQLite error: #{e.message} " \
              "(mode=ro / -shm の権限を確認)"
            2
          rescue OptionParser::ParseError
            2
          rescue => e
            err.puts "carbuncle-telemetry: #{e.class}: #{e.message}"
            2
          end

          Options = Struct.new(:db, :hours, :top, :json, keyword_init: true)

          DEFAULT_DB = "/var/lib/carbuncle/stats.db"

          def parse(argv, err: $stderr)
            options = Options.new(db: DEFAULT_DB, hours: 24, top: 10, json: false)

            parser = OptionParser.new do |o|
              o.banner = "usage: carbuncle-telemetry [options]"
              o.on("--db PATH", "telemetry SQLite path (default #{DEFAULT_DB})") { |v| options.db = v }
              o.on("--hours N", Integer, "trailing hours to summarise (default 24)") { |v| options.hours = v }
              o.on("--top N", Integer, "top blocked qnames to list (default 10)") { |v| options.top = v }
              o.on("--json", "emit JSON instead of a text table") { options.json = true }
              o.on("--version") do
                puts Carbuncle::VERSION
                return nil
              end
              o.on("--help") do
                puts o
                return nil
              end
            end

            parser.parse!(argv)
            if options.hours < 1
              raise OptionParser::InvalidArgument, "--hours must be >= 1"
            end
            if options.top < 1
              raise OptionParser::InvalidArgument, "--top must be >= 1"
            end
            options
          rescue OptionParser::ParseError => e
            err.puts "carbuncle-telemetry: #{e.message}"
            err.puts parser if defined?(parser)
            raise
          end

          # ---------- formatting ----------

          def format_json(data)
            JSON.pretty_generate({
              meta: data[:meta],
              period: {
                from: iso_local(data[:period][:from_ms]),
                to: iso_local(data[:period][:to_ms]),
                total: data[:period][:total],
                blocked: data[:period][:blocked],
                cached: data[:period][:cached],
                block_pct: data[:period][:block_pct],
                cache_pct: data[:period][:cache_pct],
                avg_latency_ms: data[:period][:avg_latency_ms],
                dnssec: dnssec_json(data[:period][:dnssec]),
                dot: dot_json(data[:period][:dot]),
                doh: doh_json(data[:period][:doh]),
                adot: adot_json(data[:period][:adot])
              },
              hourly: data[:hourly].map do |h|
                {
                  hour: iso_local(h[:hour_ms]),
                  total: h[:total],
                  blocked: h[:blocked],
                  cached: h[:cached],
                  avg_latency_ms: h[:avg_latency_ms],
                  provisional: h[:provisional],
                  dnssec_secure: h[:dnssec_secure],
                  dnssec_insecure: h[:dnssec_insecure],
                  dnssec_bogus: h[:dnssec_bogus],
                  dnssec_indeterminate: h[:dnssec_indeterminate],
                  dnssec_secure_pct: h[:dnssec_secure_pct],
                  **DOT_EVENTS.each_with_object({}) { |e, acc| acc[:"dot_#{e}"] = h[:"dot_#{e}"] },
                  queries_per_dot_conn: h[:queries_per_dot_conn],
                  **DOH_EVENTS.each_with_object({}) { |e, acc| acc[:"doh_#{e}"] = h[:"doh_#{e}"] },
                  queries_per_doh_conn: h[:queries_per_doh_conn],
                  **ADOT_EVENTS.each_with_object({}) { |e, acc| acc[:"adot_#{e}"] = h[:"adot_#{e}"] },
                  adot_encrypted_pct: h[:adot_encrypted_pct],
                  queries_per_adot_conn: h[:queries_per_adot_conn]
                }
              end,
              by_engine: data[:by_engine],
              top_blocked: data[:top_blocked],
              db_size: data[:db_size]
            })
          end

          def format_text(data)
            p = data[:period]
            lines = []
            lines << "Period: last #{data[:meta][:hours]}h " \
              "(#{human_local(p[:from_ms])} – #{human_local(p[:to_ms])})"
            lines << "Total:       #{p[:total]}"
            lines << "Blocked:     #{p[:blocked]} (#{pct(p[:block_pct])})"
            lines << "Cached:      #{p[:cached]} (#{pct(p[:cache_pct])})"
            dn = p[:dnssec]
            lines << format(
              "DNSSEC:      secure %d  insecure %d  bogus %d  indeterminate %d  (secure %s)",
              dn[:dnssec_secure], dn[:dnssec_insecure], dn[:dnssec_bogus],
              dn[:dnssec_indeterminate], pct(dn[:dnssec_secure_pct])
            )
            dt = p[:dot]
            if dt && DOT_EVENTS.any? { |e| dt[:"dot_#{e}"].to_i > 0 }
              lines << format(
                "DoT in:      %d queries over %d conns (%s per conn)  handshake fail %d%s",
                dt[:dot_listener_queries], dt[:dot_listener_handshake_ok],
                dt[:queries_per_dot_conn] ? format("%.1f", dt[:queries_per_dot_conn]) : "-",
                dt[:dot_listener_handshake_fail],
                # Only shown when non-zero: hitting dot_max_connections means
                # clients were turned away and wants to stand out, but a zero
                # would just be noise on every run.
                dt[:dot_listener_conn_refused].to_i.zero? ? "" : format("  REFUSED %d", dt[:dot_listener_conn_refused])
              )
              up_total = dt[:dot_iterator_handshake_ok].to_i + dt[:dot_iterator_handshake_fail].to_i +
                dt[:dot_iterator_query_fail].to_i + dt[:dot_iterator_all_failed].to_i
              if up_total > 0
                lines << format(
                  "DoT out:     handshake ok %d  fail %d  query fail %d  all failed %d",
                  dt[:dot_iterator_handshake_ok], dt[:dot_iterator_handshake_fail],
                  dt[:dot_iterator_query_fail], dt[:dot_iterator_all_failed]
                )
              end
            end
            dh = p[:doh]
            if dh && DOH_EVENTS.any? { |e| dh[:"doh_#{e}"].to_i > 0 }
              lines << format(
                "DoH in:      %d queries over %d conns (%s per conn)  handshake fail %d%s",
                dh[:doh_listener_queries], dh[:doh_listener_handshake_ok],
                dh[:queries_per_doh_conn] ? format("%.1f", dh[:queries_per_doh_conn]) : "-",
                dh[:doh_listener_handshake_fail],
                dh[:doh_listener_conn_refused].to_i.zero? ? "" : format("  REFUSED %d", dh[:doh_listener_conn_refused])
              )
            end
            ad = p[:adot]
            if ad && ADOT_EVENTS.any? { |e| ad[:"adot_#{e}"].to_i > 0 }
              lines << format(
                "ADoT:        encrypted %d / cleartext %d (%s)  handshakes %d ok / %d fail  new %d  fallback %d  %s q/conn",
                ad[:adot_sent_encrypted], ad[:adot_sent_cleartext], pct(ad[:adot_encrypted_pct]),
                ad[:adot_handshake_ok], ad[:adot_handshake_fail], ad[:adot_probe_ok], ad[:adot_fallback],
                ad[:queries_per_adot_conn] ? format("%.1f", ad[:queries_per_adot_conn]) : "-"
              )
            end
            lines << "Avg latency: #{latency(p[:avg_latency_ms])}"
            lines << ""
            lines << "Hourly:"
            lines << "  hour                 total  blocked  cached  avg_latency  dnssec%"
            data[:hourly].each do |h|
              flag = h[:provisional] ? " *" : ""
              lines << format(
                "  %-19s  %5d  %7d  %6d  %11s  %7s%s",
                human_local(h[:hour_ms]), h[:total], h[:blocked], h[:cached],
                latency(h[:avg_latency_ms]), pct(h[:dnssec_secure_pct]), flag
              )
            end
            lines << ""
            lines << "By engine:"
            if data[:by_engine].empty?
              lines << "  (none)"
            else
              lines << "  engine    total  blocked  cached  block%  dnssec%"
              data[:by_engine].each do |e|
                lines << format(
                  "  %-8s  %5d  %7d  %6d  %7s  %7s",
                  e[:engine], e[:total], e[:blocked], e[:cached], pct(e[:block_pct]),
                  pct(e[:dnssec_secure_pct])
                )
              end
            end
            lines << ""
            lines << "Top blocked:"
            if data[:top_blocked].empty?
              lines << "  (none)"
            else
              data[:top_blocked].each do |row|
                lines << format("  %6d  %s", row[:count], row[:qname])
              end
            end
            lines << ""
            lines << "DB size: #{human_size(data[:db_size])}"
            lines.join("\n")
          end

          # Period DoT counters as a nested object, mirroring dnssec_json. Keys
          # drop the dot_ prefix; queries_per_dot_conn rides along as `reuse`
          # since that is what the number is for (ADR-049/051).
          def dot_json(d)
            return nil if d.nil?
            DOT_EVENTS.each_with_object({}) { |e, acc| acc[e.to_sym] = d[:"dot_#{e}"] }
              .merge(queries_per_conn: d[:queries_per_dot_conn])
          end

          # Same shape for DoH (ADR-058).
          def doh_json(d)
            return nil if d.nil?
            DOH_EVENTS.each_with_object({}) { |e, acc| acc[e.to_sym] = d[:"doh_#{e}"] }
              .merge(queries_per_conn: d[:queries_per_doh_conn])
          end

          # And for ADoT (ADoT spec §6.5).
          def adot_json(d)
            return nil if d.nil?
            ADOT_EVENTS.each_with_object({}) { |e, acc| acc[e.to_sym] = d[:"adot_#{e}"] }
              .merge(encrypted_pct: d[:adot_encrypted_pct], queries_per_conn: d[:queries_per_adot_conn])
          end

          # Period DNSSEC counts as a nested JSON object with unprefixed keys
          # (the flat per-hour / per-engine rows keep the dnssec_ prefix).
          def dnssec_json(d)
            {
              secure: d[:dnssec_secure],
              insecure: d[:dnssec_insecure],
              bogus: d[:dnssec_bogus],
              indeterminate: d[:dnssec_indeterminate],
              evaluated: d[:dnssec_evaluated],
              secure_pct: d[:dnssec_secure_pct]
            }
          end

          def pct(value)
            value.nil? ? "n/a" : format("%.1f%%", value)
          end

          def latency(value)
            value.nil? ? "—" : format("%.1f ms", value)
          end

          def iso_local(epoch_ms)
            Time.at(epoch_ms / 1000.0).iso8601
          end

          def human_local(epoch_ms)
            Time.at(epoch_ms / 1000.0).strftime("%Y-%m-%d %H:%M")
          end

          def human_size(db_size)
            "#{mib(db_size[:total_bytes])} " \
              "(db #{mib(db_size[:db_bytes])} + wal #{mib(db_size[:wal_bytes])})"
          end

          def mib(bytes)
            format("%.1f MiB", bytes / (1024.0 * 1024.0))
          end
        end
      end
    end
  end
end
