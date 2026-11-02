# frozen_string_literal: true

require "async"
require "async/semaphore"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 6 spec C-3 / ADR-072 — the FiberEngine's per-authority in-flight
        # cap (design doc §9.3.4 fetch limit), the counterpart of the Ractor
        # FetchLimiter: at most limits.per_ns_inflight queries to one IP at a
        # time, across every resolution. A random-subdomain flood cannot pile
        # unbounded fibers and sockets onto one slow server. A slot that does
        # not free up within the caller's timeout reports BUSY, and the
        # caller moves on to the next server.
        class FetchLimiter
          BUSY = :busy
          MAX_SERVERS = 10_000

          def initialize(limit:, max_servers: MAX_SERVERS)
            @limit = limit
            @max_servers = max_servers
            @sems = {} # ip => Async::Semaphore, insertion-ordered LRU
          end

          def size = @sems.size

          # Run the block holding one of `ip`'s slots.
          # @param timeout [Numeric] seconds to wait for a slot
          # @return the block's value, or BUSY when no slot freed in time
          def with_slot(ip, timeout)
            # Evict before putting this IP back: evicting it after could drop
            # the very semaphore this call is about to take, and the next
            # caller would build a second one — twice the cap for that IP.
            sem = @sems.delete(ip)
            evict_idle
            sem ||= Async::Semaphore.new(@limit)
            @sems[ip] = sem
            return BUSY if timeout <= 0
            begin
              Async::Task.current.with_timeout(timeout) { sem.acquire }
            rescue Async::TimeoutError
              return BUSY
            end
            begin
              yield
            ensure
              sem.release
            end
          end

          private

          # Make room for one more entry within max_servers, dropping the least
          # recently used semaphores nobody holds or waits on.
          def evict_idle
            return if @sems.size < @max_servers
            @sems.each do |ip, sem|
              break if @sems.size < @max_servers
              @sems.delete(ip) if sem.count.zero? && !sem.blocking?
            end
          end
        end
      end
    end
  end
end
