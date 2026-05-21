# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Plain wrapper around Pure::Cache::LRU used by each Iterator Ractor
        # for hot-path lookups (Phase 1 spec §6.4 / Q15 / Q35).
        # On `:wl_cache_flush` broadcast from CacheRactor the Iterator simply
        # replaces this with a fresh instance (no Ractor membrane crosses).
        class WorkerLocalCache
          def initialize(capacity:)
            @capacity = capacity
            @lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: capacity)
          end

          def get(key, now:)
            @lru.get(key, now: now)
          end

          def put(key, entry)
            @lru.put(key, entry)
          end

          def flush!
            @lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: @capacity)
          end

          def size
            @lru.size
          end
        end
      end
    end
  end
end
