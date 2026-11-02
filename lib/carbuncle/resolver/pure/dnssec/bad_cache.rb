# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # Phase 6 spec B-5 / ADR-069 — the "BAD cache" of RFC 4035 §4.7: a
        # question that validated bogus is remembered for TTL_SEC, and asking it
        # again in that window gets the same SERVFAIL + EDE without another
        # resolution or another round of crypto. Pure (no IO, no clock): callers
        # pass monotonic seconds. Only the FiberEngine uses it; the response is
        # the same with or without it, so the other engines just re-resolve.
        class BadCache
          TTL_SEC = 60

          Record = Data.define(:expires_at, :reason, :ede)

          # @param capacity [Integer] entries kept (LRU)
          def initialize(capacity: 10_000)
            @capacity = capacity
            @store = {} # Cache::Key => Record, insertion-ordered LRU
          end

          def size = @store.size

          # @param key [Pure::Cache::Key] the client's question
          # @param reason [Symbol] the Chain's bogus reason
          # @param ede [Array] EDE options to send back (DnssecValidation::Result#ede_options)
          def insert(key, reason:, ede:, now:)
            @store.delete(key)
            @store[key] = Record.new(expires_at: now + TTL_SEC, reason: reason, ede: ede)
            @store.shift while @store.size > @capacity
          end

          # @return [Record, nil] a live record for `key`
          def lookup(key, now:)
            rec = @store[key]
            return nil unless rec
            if rec.expires_at <= now
              @store.delete(key)
              return nil
            end
            rec
          end

          def clear
            @store.clear
          end
        end
      end
    end
  end
end
