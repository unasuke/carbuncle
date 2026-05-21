# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Central LRU + coalescing in-flight table + WL invalidation broadcast.
        # See Phase 1 spec §6.5 / Q5 / Q6 / Q28 / Q32.
        #
        # Protocol:
        #   [:get, key, requester]   → :cache_hit / :wait / :iterate
        #   [:put, key, entry]       → drain waiters with :resolved + broadcast :wl_cache_flush
        #   [:iterate_failed, key]   → drain waiters with :iterate_failed
        #   [:flush]                 → reset LRU + broadcast :wl_cache_flush (in-flight kept)
        #   [:set_iterators, [...]]  → register Iterator Ractors to broadcast invalidations to
        #   [:stats, requester]      → snapshot
        #   :stop                    → exit
        module CacheRactor
          # @param capacity [Integer]
          # @return [::Ractor]
          def self.spawn(capacity:)
            ::Ractor.new(capacity, name: "cache") do |cap|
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
                  elsif in_flight.key?(key)
                    in_flight[key] << requester
                    requester << [:wait, key]
                  else
                    in_flight[key] = []
                    requester << [:iterate, key]
                  end
                when :put
                  _, key, entry = msg
                  lru.put(key, entry)
                  waiters = in_flight.delete(key) || []
                  waiters.each { |w| w << [:resolved, key, entry] }
                  iterators.each { |r| r << [:wl_cache_flush] }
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
        end
      end
    end
  end
end
