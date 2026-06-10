# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Per-client rate-limit token bucket. Plain Ruby object (no Ractor, no
      # fiber), shared by both engines: the RactorEngine Listener keeps a
      # per-client LRU of these (Phase 1 spec §6.10 / Q3), and the FiberEngine
      # listener keeps the same LRU in the single event-loop thread (Phase 3
      # spec §6.9 / ADR-031). Not shared across Listener Ractors — duplicated by
      # design.
      class TokenBucket
        attr_reader :qps, :burst

        def initialize(qps:, burst:, now:)
          @qps = qps.to_f
          @burst = burst.to_f
          @tokens = @burst
          @last_refill_at = now
        end

        # Attempt to spend one token. Returns true if the request is allowed,
        # false if the bucket is empty.
        def consume(now)
          elapsed = now - @last_refill_at
          if elapsed > 0
            @tokens = [@tokens + (elapsed * @qps), @burst].min
            @last_refill_at = now
          end
          if @tokens >= 1.0
            @tokens -= 1.0
            true
          else
            false
          end
        end
      end
    end
  end
end
