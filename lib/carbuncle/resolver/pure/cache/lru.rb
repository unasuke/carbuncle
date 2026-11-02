# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Cache
        # Single-threaded LRU cache. Concurrency control is the Engine's responsibility.
        # `now` arguments are caller-supplied monotonic seconds (Float); the cache never
        # reads the clock itself so that it stays a pure data structure.
        class LRU
          attr_reader :capacity

          def initialize(capacity:, accept_indeterminate: true)
            raise ArgumentError, "capacity must be positive" if capacity <= 0
            @capacity = capacity
            @accept_indeterminate = accept_indeterminate
            @store = {}
          end

          # @param key [Key]
          # @param now [Float] monotonic seconds; if given, expired entries are lazy-evicted
          # @return [Entry, nil]
          def get(key, now: nil)
            entry = @store.delete(key)
            return nil if entry.nil?

            if now && expired?(entry, now)
              return nil
            end

            @store[key] = entry
            entry
          end

          # @param key [Key]
          # @param entry [Entry]
          # @return [void]
          # @return [Integer] number of entries shifted out to make room.
          #   0 when the entry was unacceptable, when the key already existed
          #   (in-place update), or when capacity was not exceeded.
          def put(key, entry)
            return 0 unless acceptable?(entry)
            # Glue never displaces a live answer (ADR-070).
            if entry.glue? && (current = @store[key]) && !current.glue? && !expired?(current, entry.inserted_at)
              return 0
            end

            @store.delete(key) if @store.key?(key)
            @store[key] = entry

            evicted = 0
            while @store.size > @capacity
              @store.shift
              evicted += 1
            end
            evicted
          end

          # @param key [Key]
          # @return [Entry, nil] the removed entry
          def delete(key)
            @store.delete(key)
          end

          # Scan all entries and drop expired ones.
          # @param now [Float] monotonic seconds
          # @return [Integer] number of entries evicted
          def evict_expired(now)
            evicted = 0
            @store.delete_if do |_k, entry|
              if expired?(entry, now)
                evicted += 1
                true
              else
                false
              end
            end
            evicted
          end

          def size
            @store.size
          end

          def keys
            @store.keys
          end

          private

          def expired?(entry, now)
            entry.inserted_at + entry.ttl < now
          end

          def acceptable?(entry)
            case entry.dnssec_state
            when :secure, :insecure
              true
            when :indeterminate
              @accept_indeterminate
            else
              false
            end
          end
        end
      end
    end
  end
end
