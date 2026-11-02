# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # In-memory counter + JSON-logger event sink. Phase 1 kept Phase 1 stats
        # in memory; Phase 2 spec §6.2 / ADR-026 adds the SQLite relay path —
        # when `db_enabled: true` and `main_ractor:` is passed, the Ractor
        # forwards :record_query / :rollup_now / :retention_sweep events to the
        # main Ractor inbox (where the Engine's router Thread dispatches them to
        # the SQLite writer Thread).
        #
        # Ruby 4.0.4 removed `Ractor.yield`; the cross-Ractor channel we use is
        # the inbox + `<<` shovel operator. main_ractor must be a Ractor (the
        # `Ractor.current` of the thread that calls Engine#start).
        #
        # See spec §6.8 (Q24), §6.16 (Q20), §6.1 / ADR-026 (SQLite ownership).
        module TelemetryRactor
          KNOWN_KEYS = %i[
            queries_received
            queries_blocked
            queries_rate_limited
            queries_servfail
            queries_recorded
            queries_tcp_fallback
            cache_hits
            cache_misses
            cache_size_estimated
            ractor_died
          ].freeze

          # @param level [Symbol] :debug | :info | :warn | :error
          # @param db_enabled [Boolean] gate on the SQLite relay path (also
          #   gates the internal rollup / retention timer Threads). When false
          #   the Ractor behaves exactly like Phase 1.
          # @param main_ractor [Ractor, nil] target for the relay messages
          #   ([:db_write, row] / [:rollup, hour, prov] / [:sweep]). Required
          #   when db_enabled is true. The Ractor itself is shareable.
          # @return [Ractor]
          def self.spawn(level: :info, db_enabled: false, main_ractor: nil)
            level_sym = level.to_sym
            relay_target = (db_enabled && main_ractor) ? main_ractor : nil
            ::Ractor.new(level_sym, db_enabled, relay_target, name: "telemetry") do |lvl, db_on, target|
              logger = Carbuncle::Resolver::Shared::JsonLogger.new(level: lvl, component: "telemetry")
              counters = Hash.new(0)
              # Per-hour DNSSEC tally: {hour_ms => {dnssec_state => count}}. Lives
              # here (next to the relay) so the rollup relay can ship it to the DB
              # writer; never summed from the partition (ADR-041). Only populated
              # when a db relay target exists, and each closed hour is dropped on
              # its finalize rollup to keep memory bounded.
              dnssec_by_hour = {}
              # DoT layer-2 tally (ADR-051), same gating and lifetime as the
              # DNSSEC one. Independent of logging.level: listener.dot_handshake_ok
              # is a debug event but its counter must move at info too.
              dot_by_hour = {}
              # blocked_only allow rows: {hour_ms => {total:, cached:,
              # latency_sum_ms:}} (Phase 6 spec F-1).
              skipped_by_hour = {}
              started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)

              if db_on && target
                # Rollup ticker: every 60s, refresh the current hour's
                # provisional row (ADR-024) and, on an hour rollover, finalize
                # the just-closed hour + sweep any older stragglers
                # (TelemetryDB.tick_rollups).
                Thread.new do
                  last_hour = nil
                  loop do
                    sleep 60
                    now_ms = (Time.now.to_f * 1000).to_i
                    Carbuncle::Resolver::Shared::TelemetryDB.tick_rollups(last_hour, now_ms).each do |action|
                      ::Ractor.current << ((action.first == :rollup) ? [:rollup_now, action[1], action[2]] : action)
                    end
                    last_hour = now_ms - (now_ms % 3_600_000)
                  rescue
                    break
                  end
                end
                # Retention sweeper: hourly DROP TABLE for old partitions
                # (ADR-023).
                Thread.new do
                  loop do
                    sleep 3600
                    ::Ractor.current << [:retention_sweep]
                  rescue
                    break
                  end
                end
              end

              loop do
                msg = ::Ractor.receive
                case msg
                when :stop
                  break
                else
                  if msg.is_a?(Array)
                    case msg.first
                    when :increment
                      counters[msg[1]] += 1
                    when :counter_set
                      counters[msg[1]] = msg[2]
                    when :event
                      _, ev_level, name, payload = msg
                      logger.public_send(ev_level, name, **(payload || {}))
                    when :dump
                      requester = msg[1]
                      snapshot = counters.dup
                      snapshot[:_uptime_sec] = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at
                      requester << snapshot
                    when :record_query
                      row = msg[1]
                      counters[:queries_recorded] += 1
                      decision = row[:decision]
                      counters[:"queries_decision_#{decision}"] += 1 if decision
                      target << [:db_write, row] if target
                    when :dnssec_observe
                      # Gated on `target`: with no DB relay there is nothing to
                      # flush the tally into, so discard rather than grow it
                      # unboundedly (ADR-041).
                      if target
                        _, ts, state = msg
                        hour = ts - (ts % 3_600_000)
                        (dnssec_by_hour[hour] ||= Hash.new(0))[state] += 1
                      end
                    when :dot_observe
                      if target
                        _, ts, key = msg
                        hour = ts - (ts % 3_600_000)
                        (dot_by_hour[hour] ||= Hash.new(0))[key] += 1
                      end
                    when :skipped_observe
                      # A blocked_only allow row (Phase 6 spec F-1); gated on
                      # `target` like the DNSSEC tally.
                      if target
                        _, ts, cached, latency_ms = msg
                        Carbuncle::Resolver::Shared::TelemetryDB.tally_skipped(skipped_by_hour, ts - (ts % 3_600_000), cached, latency_ms)
                      end
                    when :rollup_now
                      hour_ms, provisional = msg[1], msg[2]
                      if target
                        prov = provisional ? true : false
                        target << [:rollup, hour_ms, prov, dnssec_by_hour[hour_ms]&.dup || {},
                          dot_by_hour[hour_ms]&.dup || {}, skipped_by_hour[hour_ms]&.dup || {}]
                        unless prov
                          dnssec_by_hour.delete(hour_ms)
                          dot_by_hour.delete(hour_ms)
                          skipped_by_hour.delete(hour_ms)
                        end
                      end
                    when :finalize_sweep
                      target << [:finalize_sweep] if target
                    when :retention_sweep
                      target << [:sweep] if target
                    end
                  end
                end
              end
            end
          end
        end
      end
    end
  end
end
