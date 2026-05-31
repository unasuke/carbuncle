# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Central per-NS in-flight limiter (Phase 1 spec §6.11 / Q4).
        # Iterator sends [:acquire, addr_string, requester] before each query_ns,
        # waits for [:granted, addr_string], runs the upstream query, then sends
        # [:release, addr_string]. The addr_string is the NS IP only (no port);
        # see iterator.rb#unwrap_addr.
        #
        # Phase 2 spec §6.2 / Q20 — also emits two debug-level fetch_limiter.*
        # telemetry events (queued / released) when the spawner passes a
        # `telemetry:` Ractor reference. fetch_limiter.queued fires when an
        # acquire must wait (all slots busy); fetch_limiter.released fires on
        # every :release unconditionally. Drop the argument (or leave it nil)
        # to fall back to Phase 1 behavior.
        module FetchLimiter
          # @param limit [Integer] per-NS in-flight cap (Limits v0 = 4)
          # @param telemetry [::Ractor?] when given, fetch_limiter.* events are
          #   forwarded for the JsonLogger to filter by level.
          # @return [Ractor]
          def self.spawn(limit:, telemetry: nil)
            ::Ractor.new(limit, telemetry, name: "fetch_limiter") do |max_inflight, tel|
              counts = Hash.new(0)
              waiters = Hash.new { |h, k| h[k] = [] }
              loop do
                msg = ::Ractor.receive
                case msg
                when :stop
                  break
                else
                  if msg.is_a?(Array)
                    case msg.first
                    when :acquire
                      _, addr, requester = msg
                      if counts[addr] < max_inflight
                        counts[addr] += 1
                        requester << [:granted, addr]
                      else
                        waiters[addr] << requester
                        if tel
                          tel << [:event, :debug, "fetch_limiter.queued", {
                            ns_addr: addr,
                            queue_depth_at_event: waiters[addr].size
                          }]
                        end
                      end
                    when :release
                      _, addr = msg
                      if tel
                        tel << [:event, :debug, "fetch_limiter.released", {ns_addr: addr}]
                      end
                      counts[addr] -= 1 if counts[addr] > 0
                      next_waiter = waiters[addr].shift
                      if next_waiter
                        counts[addr] += 1
                        next_waiter << [:granted, addr]
                      end
                    when :stats
                      _, requester = msg
                      requester << {counts: counts.dup, waiters: waiters.transform_values(&:size)}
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
