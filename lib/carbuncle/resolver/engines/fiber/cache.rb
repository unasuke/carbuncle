# frozen_string_literal: true

require "async"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 3 spec §6.4 / §6.5 — single-threaded cache for FiberEngine.
        #
        # Wraps one Pure::Cache::LRU (no two-tier / no wl_cache_flush — there is
        # only the one event-loop thread) plus an in-flight coalescing table
        # keyed by Cache::Key. Mirrors the RactorEngine CacheRactor's :get /
        # :put / :iterate_failed protocol, but the waiter queue is an
        # Async::Condition instead of a Ractor mailbox.
        #
        # Because the whole engine runs in a single fiber-scheduler thread and
        # none of these methods await, lookup() is naturally race-free: the
        # get-miss / register-in-flight sequence cannot be interleaved by
        # another query.
        class Cache
          def initialize(capacity:)
            @capacity = capacity
            @lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: capacity)
            @in_flight = {} # Cache::Key => Async::Condition
          end

          # Read-only lookup (internal sub-resolution / CNAME-target / NS-address
          # lookups). No in-flight registration — matches the RactorEngine
          # :peek path.
          def get(key, now:)
            @lru.get(key, now: now)
          end

          # Plain store with no coalescing drain. Used for delegation / NS-RRset
          # cache_put effects (the RactorEngine passes broadcast:false for these).
          def store(key, entry)
            @lru.put(key, entry)
          end

          # Drop an entry (a cached answer that validated bogus, Phase 6 B-5).
          def delete(key)
            @lru.delete(key)
          end

          def closest_delegation(qname:, qclass:, now:)
            Carbuncle::Resolver::Pure::Cache.closest_delegation(@lru, qname: qname, qclass: qclass, now: now)
          end

          def size
            @lru.size
          end

          # Reset the LRU (Control Plane flush_cache). In-flight resolutions are
          # left intact so their waiters still drain.
          def flush!
            @lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: @capacity)
          end

          # Coalescing lookup for the client-query key. Returns one of:
          #   [:hit, entry]    — fresh cache hit
          #   [:wait, cond]    — a resolution is already in flight; the caller
          #                      waits on `cond` for [:resolved, entry] / [:failed]
          #   [:iterate]       — this caller is the leader; it must resolve and
          #                      then call resolve(key, entry) / fail(key)
          # Glue is never a hit for the client's question (ADR-070): the leader
          # resolves and its answer replaces the glue.
          def lookup(key, now:)
            entry = @lru.get(key, now: now)
            return [:hit, entry] if entry && !entry.glue?
            cond = @in_flight[key]
            if cond
              [:wait, cond]
            else
              @in_flight[key] = Async::Condition.new
              [:iterate]
            end
          end

          # Leader finished resolving. Cache the entry (when cacheable) and wake
          # every waiter with the entry, or wake them as failed when there is no
          # cacheable entry (exotic rcode) so they don't hang.
          def resolve(key, entry)
            @lru.put(key, entry) if entry
            cond = @in_flight.delete(key)
            cond&.signal(entry ? [:resolved, entry] : [:failed])
          end

          # Leader failed (servfail / timeout) without producing an entry. Wake
          # waiters as failed and clear the in-flight slot.
          def fail(key)
            cond = @in_flight.delete(key)
            cond&.signal([:failed])
          end
        end
      end
    end
  end
end
