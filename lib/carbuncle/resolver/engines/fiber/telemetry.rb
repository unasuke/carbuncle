# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 3 spec §6.6 — telemetry SQLite writer for FiberEngine.
        #
        # The sqlite3 C extension does synchronous I/O that the fiber scheduler
        # cannot yield, so a write would block the whole event loop. Following
        # the RactorEngine ADR-026 shape, the TelemetryDB is owned by a
        # dedicated writer Thread; fibers push rows onto a Thread::Queue and
        # return immediately. Two timer Threads issue the periodic rollup
        # (60s, ADR-024) and retention sweep (3600s, ADR-023).
        #
        # When db_path is nil the whole thing is inert (record_query is a no-op),
        # exactly like the RactorEngine with telemetry disabled.
        class Telemetry
          def initialize(db_path:, retention_days:, engine_name:)
            @db_path = db_path
            @retention_days = retention_days
            @engine_name = engine_name
            @db = nil
            @queue = nil
            @writer = nil
            @rollup_timer = nil
            @sweep_timer = nil
            # Per-hour DNSSEC tally {hour_ms => {dnssec_state => count}}, only
            # touched on the writer Thread (ADR-041). Never summed from the
            # partition; shipped into rollup_hour(extra_dnssec:) and dropped per
            # closed hour on finalize.
            @dnssec_by_hour = {}
            # Same shape for the DoT layer-2 counters (ADR-051). Kept separate
            # from the JSON events so the tally is unaffected by logging.level —
            # listener.dot_handshake_ok is a debug event, but its counter has to
            # move at info too or connection reuse is invisible in production.
            @dot_by_hour = {}
            # And the same for DoH (ADR-058) and ADoT (ADoT spec §6.5).
            @doh_by_hour = {}
            @adot_by_hour = {}
            # And for the allow rows query_log: blocked_only keeps out of
            # queries_* (Phase 6 spec F-1): {hour_ms => {total:, cached:,
            # latency_sum_ms:}}, shipped as rollup_hour's extra_* arguments.
            @skipped_by_hour = {}
          end

          def enabled?
            !@db_path.nil?
          end

          # @return [Integer] number of stale-provisional rows finalized at
          #   startup (0 when telemetry is disabled). The engine logs this.
          def start
            return 0 unless enabled?
            @db = Carbuncle::Resolver::Shared::TelemetryDB.new(path: @db_path, retention_days: @retention_days)
            # Synchronously finalize the backlog of closed-but-provisional hours
            # before the writer/timer Threads start touching @db.
            swept = @db.finalize_stale_provisional(Time.now)
            @queue = Thread::Queue.new
            @writer = Thread.new { writer_loop }
            @rollup_timer = Thread.new { rollup_loop }
            @sweep_timer = Thread.new { sweep_loop }
            swept
          end

          # Fiber-side enqueue: O(1), never blocks the event loop on SQLite.
          def record_query(row)
            @queue&.push([:db_write, row])
          end

          # Fiber-side DNSSEC observation, independent of the blocked_only skip in
          # record_query (allow rows are dropped from queries_* but still counted).
          # No-op when telemetry is disabled (@queue is nil), symmetric with the
          # RactorEngine's target gating (ADR-041).
          def observe_dnssec(ts, state)
            @queue&.push([:dnssec_observe, ts, state])
          end

          # A row the blocked_only gate kept out of record_query: still counted
          # in stats_hourly's total / cached / avg_latency_ms (F-1).
          def observe_skipped(row)
            cached = Carbuncle::Resolver::Shared::TelemetryDB::CACHED_VALUES.include?(row[:cache])
            @queue&.push([:skipped_observe, row[:ts], cached, row[:latency_ms]])
          end

          # @param key [String] one of TelemetryDB::DOT_EVENTS
          def observe_dot(ts, key)
            @queue&.push([:dot_observe, ts, key])
          end

          # @param key [String] one of TelemetryDB::DOH_EVENTS
          def observe_doh(ts, key)
            @queue&.push([:doh_observe, ts, key])
          end

          # @param key [String] one of TelemetryDB::ADOT_EVENTS
          def observe_adot(ts, key)
            @queue&.push([:adot_observe, ts, key])
          end

          def stop
            [@rollup_timer, @sweep_timer].each do |t|
              t&.kill
            rescue
              nil
            end
            if @writer && @queue
              @queue.push(:__stop__)
              begin
                @writer.join(2)
              rescue
                nil
              end
            end
            @db&.close
          end

          private

          def writer_loop
            loop do
              msg = @queue.pop
              break if msg == :__stop__
              begin
                case msg.first
                when :db_write then @db.insert_query(msg[1])
                when :dnssec_observe
                  hour = msg[1] - (msg[1] % 3_600_000)
                  (@dnssec_by_hour[hour] ||= Hash.new(0))[msg[2]] += 1
                when :dot_observe
                  hour = msg[1] - (msg[1] % 3_600_000)
                  (@dot_by_hour[hour] ||= Hash.new(0))[msg[2]] += 1
                when :doh_observe
                  hour = msg[1] - (msg[1] % 3_600_000)
                  (@doh_by_hour[hour] ||= Hash.new(0))[msg[2]] += 1
                when :adot_observe
                  hour = msg[1] - (msg[1] % 3_600_000)
                  (@adot_by_hour[hour] ||= Hash.new(0))[msg[2]] += 1
                when :skipped_observe
                  hour = msg[1] - (msg[1] % 3_600_000)
                  Carbuncle::Resolver::Shared::TelemetryDB.tally_skipped(@skipped_by_hour, hour, msg[2], msg[3])
                when :rollup
                  skipped = @skipped_by_hour[msg[1]] || {}
                  @db.rollup_hour(msg[1], provisional: msg[2], engine: @engine_name,
                    extra_total: skipped[:total] || 0,
                    extra_cached: skipped[:cached] || 0,
                    extra_latency_sum_ms: skipped[:latency_sum_ms] || 0,
                    extra_dnssec: @dnssec_by_hour[msg[1]] || {},
                    extra_dot: @dot_by_hour[msg[1]] || {},
                    extra_doh: @doh_by_hour[msg[1]] || {},
                    extra_adot: @adot_by_hour[msg[1]] || {})
                  unless msg[2]
                    @dnssec_by_hour.delete(msg[1])
                    @dot_by_hour.delete(msg[1])
                    @doh_by_hour.delete(msg[1])
                    @adot_by_hour.delete(msg[1])
                    @skipped_by_hour.delete(msg[1])
                  end
                when :finalize_sweep then @db.finalize_stale_provisional(Time.now)
                when :sweep then @db.drop_old_partitions(Time.now)
                end
              rescue => e
                warn "[fiber telemetry writer] #{e.class}: #{e.message}"
              end
            end
          end

          def rollup_loop
            last_hour = nil
            loop do
              sleep 60
              now_ms = (Time.now.to_f * 1000).to_i
              Carbuncle::Resolver::Shared::TelemetryDB.tick_rollups(last_hour, now_ms).each do |action|
                @queue.push(action)
              end
              last_hour = now_ms - (now_ms % 3_600_000)
            rescue
              break
            end
          end

          def sweep_loop
            loop do
              sleep 3600
              @queue.push([:sweep])
            rescue
              break
            end
          end
        end
      end
    end
  end
end
