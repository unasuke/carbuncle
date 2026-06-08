# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Central LRU + coalescing in-flight table + WL invalidation broadcast.
        # See Phase 1 spec §6.5 / Q5 / Q6 / Q28 / Q32.
        #
        # Phase 2 spec §6.2 / Q20 — also emits five debug-level cache.*
        # telemetry events (hit / miss / coalesced / put / evict) when the
        # spawner passes a `telemetry:` Ractor reference. Drop the argument
        # (or leave it nil) to fall back to Phase 1 behavior.
        #
        # Protocol:
        #   [:get, key, requester]   → :cache_hit / :wait / :iterate
        #   [:peek, key, requester]  → :peek_hit / :peek_miss (no in-flight side effect)
        #   [:delegation_lookup, qname, requester] → [:delegation_result, qname, Delegation|nil]
        #   [:put, key, entry, ?broadcast] → drain waiters with :resolved; broadcast
        #                              :wl_cache_flush unless broadcast == false
        #                              (delegation/NS-address puts pass false)
        #   [:iterate_failed, key]   → drain waiters with :iterate_failed
        #   [:flush]                 → reset LRU + broadcast :wl_cache_flush (in-flight kept)
        #   [:set_iterators, [...]]  → register Iterator Ractors to broadcast invalidations to
        #   [:stats, requester]      → snapshot
        #   :stop                    → exit
        module CacheRactor
          # @param capacity [Integer]
          # @param telemetry [::Ractor?] when given, cache.* events are
          #   forwarded for the JsonLogger to filter by level.
          # @return [::Ractor]
          def self.spawn(capacity:, telemetry: nil)
            ::Ractor.new(capacity, telemetry, name: "cache") do |cap, tel|
              lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: cap)
              in_flight = {} # Cache::Key => Array<Ractor>
              iterators = [] # set later via :set_iterators
              loop do
                msg = ::Ractor.receive
                break if msg == :stop
                next unless msg.is_a?(Array)

                case msg.first
                when :set_iterators
                  iterators = (msg[1] || []).dup.freeze
                when :get
                  _, key, requester = msg
                  now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                  entry = lru.get(key, now: now)
                  if entry
                    requester << [:cache_hit, key, entry]
                    Carbuncle::Resolver::Engines::Ractor::CacheRactor.emit(tel, "cache.hit", key)
                  elsif in_flight.key?(key)
                    in_flight[key] << requester
                    requester << [:wait, key]
                    Carbuncle::Resolver::Engines::Ractor::CacheRactor.emit(tel, "cache.coalesced", key,
                      waiter_count: in_flight[key].size)
                  else
                    in_flight[key] = []
                    requester << [:iterate, key]
                    Carbuncle::Resolver::Engines::Ractor::CacheRactor.emit(tel, "cache.miss", key)
                  end
                when :peek
                  # Read-only lookup used by internal sub-resolution (NS-address)
                  # cache checks: returns hit/miss WITHOUT registering an in-flight
                  # entry (which the positive-only NS cache would never drain on
                  # failure). Not counted in client cache.hit/miss.
                  _, key, requester = msg
                  now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                  entry = lru.get(key, now: now)
                  requester << (entry ? [:peek_hit, key, entry] : [:peek_miss, key])
                when :delegation_lookup
                  _, qname, requester = msg
                  now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                  deleg = Carbuncle::Resolver::Pure::Cache.closest_delegation(
                    lru, qname: qname, qclass: Carbuncle::Resolver::Pure::Wire::CLASS_IN, now: now
                  )
                  requester << [:delegation_result, qname, deleg]
                  Carbuncle::Resolver::Engines::Ractor::CacheRactor.emit(
                    tel, deleg ? "cache.delegation_hit" : "cache.delegation_miss", nil
                  )
                when :put
                  # Optional 4th element: broadcast wl_cache_flush to invalidate
                  # worker-local caches. Defaults to true (legacy 3-element :put).
                  # Delegation / NS-address puts pass false: the delegation cache
                  # issues ~10-20 puts per resolution, and broadcasting a whole-
                  # wl_cache flush for each one floods iterator mailboxes (each
                  # receive_for re-queues the backlog, which only drains between
                  # requests) until the daemon degrades and times out. Those
                  # entries are positive and TTL-bounded, so skipping invalidation
                  # is safe; the resolving worker still writes its own wl_cache.
                  _, key, entry, broadcast = msg
                  broadcast = true if broadcast.nil?
                  evicted = lru.put(key, entry)
                  waiters = in_flight.delete(key) || []
                  waiters.each { |w| w << [:resolved, key, entry] }
                  iterators.each { |r| r << [:wl_cache_flush] } if broadcast
                  Carbuncle::Resolver::Engines::Ractor::CacheRactor.emit(tel, "cache.put", key,
                    ttl: entry.respond_to?(:ttl) ? entry.ttl : nil)
                  if evicted > 0
                    Carbuncle::Resolver::Engines::Ractor::CacheRactor.emit(tel, "cache.evict", nil,
                      count: evicted)
                  end
                when :iterate_failed
                  _, key = msg
                  waiters = in_flight.delete(key) || []
                  waiters.each { |w| w << [:iterate_failed, key] }
                when :flush
                  lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: cap)
                  iterators.each { |r| r << [:wl_cache_flush] }
                when :stats
                  _, requester = msg
                  requester << {size: lru.size, in_flight: in_flight.size, iterators: iterators.size}
                end
              end
            end
          end

          # Send a debug-level cache.* event to the Telemetry Ractor.
          # Phase 2 spec §6.2 / Q20: payload mirrors the cache key tuple
          # (name / qtype / qclass) plus event-specific extras. Drops if
          # telemetry is nil (Phase 1 standalone spawn).
          #
          # @param tel [::Ractor?]
          # @param name [String] event name (e.g. "cache.hit")
          # @param key [Object, nil] Cache::Key; nil for cache.evict
          # @param extras [Hash] additional payload fields
          def self.emit(tel, name, key, **extras)
            return unless tel
            payload = {}
            if key
              payload[:name] = key.respond_to?(:name_lc) ? key.name_lc : nil
              payload[:qtype] = key.respond_to?(:qtype) ? key.qtype : nil
              payload[:qclass] = key.respond_to?(:qclass) ? key.qclass : nil
            end
            payload.merge!(extras)
            tel << [:event, :debug, name, payload]
          end
        end
      end
    end
  end
end
