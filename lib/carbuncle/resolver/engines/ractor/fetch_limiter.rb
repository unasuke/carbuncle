# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Central per-NS in-flight limiter (Phase 1 spec §6.11 / Q4).
        # Iterator sends [:acquire, addr_string, requester] before each query_ns,
        # waits for [:granted, addr_string], runs the upstream query, then sends
        # [:release, addr_string].
        module FetchLimiter
          # @param limit [Integer] per-NS in-flight cap (Limits v0 = 4)
          # @return [Ractor]
          def self.spawn(limit:)
            ::Ractor.new(limit, name: "fetch_limiter") do |max_inflight|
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
                      end
                    when :release
                      _, addr = msg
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
