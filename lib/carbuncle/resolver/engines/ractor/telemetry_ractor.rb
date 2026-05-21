# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # In-memory counter + JSON-logger event sink. SQLite write-through is
        # Phase 2 work; Phase 1 just keeps numbers Engine#stats can read.
        # See spec §6.8 (Q24) and §6.16 (Q20).
        module TelemetryRactor
          KNOWN_KEYS = %i[
            queries_received
            queries_blocked
            queries_rate_limited
            queries_servfail
            cache_hits
            cache_misses
            cache_size_estimated
            ractor_died
          ].freeze

          # @param level [Symbol] :debug | :info | :warn | :error
          # @return [Ractor]
          def self.spawn(level: :info)
            level_sym = level.to_sym
            ::Ractor.new(level_sym, name: "telemetry") do |lvl|
              logger = Carbuncle::Resolver::Shared::JsonLogger.new(level: lvl, component: "telemetry")
              counters = Hash.new(0)
              started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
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
