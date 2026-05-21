# frozen_string_literal: true

require "etc"

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.2 — RactorEngine entrypoint.
        #
        # Spawns Telemetry → Cache → Policy Gate → Validator pool → Iterator
        # pool → Listener pool in dependency order, wires Ractor references,
        # and exposes the Engines::Base contract (start/stop/stats/
        # reload_policy/flush_cache).
        class Engine < Engines::Base
          DEFAULT_ITERATOR_FACTOR = 2
          DEFAULT_LISTENER_WORKERS_PER_LISTENER = -> { Etc.nprocessors * 4 }
          DEFAULT_WL_CACHE_SIZE = 1000
          DEFAULT_CACHE_SIZE = 100_000

          attr_reader :config

          # @param config [#engine, #listen, #limits, #policy, #cache] minimal
          #   structural duck. For Phase 1 we accept any value that responds to
          #   the attribute readers; a real Config loader is wired in §6.19.
          def initialize(config)
            super
            @config = config
            @ractors = {}
            @supervisor = nil
            @stop_queue = Queue.new
            @stopped = false
            @started_at = nil
          end

          def start
            @started_at = monotonic
            telemetry = Carbuncle::Resolver::Engines::Ractor::TelemetryRactor.spawn(level: log_level)
            @ractors[:telemetry] = telemetry

            fetch_limiter = Carbuncle::Resolver::Engines::Ractor::FetchLimiter.spawn(limit: limits.per_ns_inflight)
            @ractors[:fetch_limiter] = fetch_limiter

            cache = Carbuncle::Resolver::Engines::Ractor::CacheRactor.spawn(capacity: cache_size)
            @ractors[:cache] = cache

            policy_gate = Carbuncle::Resolver::Engines::Ractor::PolicyGateRactor.spawn(
              initial_snapshot: initial_snapshot,
              refresh_interval: refresh_interval
            )
            @ractors[:policy_gate] = policy_gate

            validators = Carbuncle::Resolver::Engines::Ractor::ValidatorPool.spawn
            @ractors[:validators] = validators

            listeners_by_id = {}
            @ractors[:listeners] = listeners_by_id

            iterators = Array.new(iterator_count) do |i|
              Carbuncle::Resolver::Engines::Ractor::Iterator.spawn(
                id: i,
                limits: limits,
                root_hints: root_hints,
                cache: cache,
                fetch_limiter: fetch_limiter,
                telemetry: telemetry,
                initial_snapshot: initial_snapshot,
                wl_capacity: wl_cache_size
              )
            end
            @ractors[:iterators] = iterators

            # Register iterators with cache (for invalidation broadcast) and
            # with policy gate (for snapshot broadcast).
            cache << [:set_iterators, iterators.dup.freeze]
            policy_gate << [:set_iterators, iterators.dup.freeze]

            # Spawn Listener Ractors per (transport, host:port) × workers, then
            # broadcast each new listener to all Iterators via :register_listener.
            listen_specs.each do |spec|
              workers_per_listener.times do |w|
                listener_id = "#{spec[:transport]}-#{spec[:host]}-#{spec[:port]}-#{w}"
                l = Carbuncle::Resolver::Engines::Ractor::Listener.spawn(
                  id: listener_id,
                  transport: spec[:transport],
                  host: spec[:host],
                  port: spec[:port],
                  iterators: iterators.dup.freeze,
                  telemetry: telemetry,
                  rate_limit_qps: limits.per_client_qps,
                  rate_limit_burst: limits.per_client_burst
                )
                listeners_by_id[listener_id] = l
                iterators.each { |r| r << [:register_listener, listener_id, l] }
              end
            end

            telemetry << [:event, :info, "driver.started", {
              engine: "ractor",
              iterator_count: iterators.size,
              listener_count: listeners_by_id.size
            }]

            install_signal_traps
            @stop_queue.pop # block until stop signaled
            shutdown_sequence
          end

          def stop
            return if @stopped
            @stopped = true
            @stop_queue << :stop
          end

          def stats
            return {} if @ractors[:telemetry].nil?
            @ractors[:telemetry] << [:dump, ::Ractor.current]
            snap = ::Ractor.receive
            snap[:engine] = "ractor"
            snap[:uptime_sec] = snap.delete(:_uptime_sec)
            snap
          end

          def reload_policy
            return unless @ractors[:policy_gate]
            @ractors[:policy_gate] << [:reload, "manual"]
          end

          def flush_cache
            return unless @ractors[:cache]
            @ractors[:cache] << [:flush]
          end

          private

          def shutdown_sequence
            telemetry = @ractors[:telemetry]
            (@ractors[:listeners] || {}).each_value do |l|
              l << :stop
            rescue
              nil
            end
            (@ractors[:iterators] || []).each { |r|
              begin
                r << :stop
              rescue
                nil
              end
            }
            [:policy_gate, :validators, :cache, :fetch_limiter].each do |k|
              r = @ractors[k]
              next unless r
              if r.respond_to?(:stop)
                r.stop
              else
                begin
                  r << :stop
                rescue
                  nil
                end
              end
            end
            if telemetry
              telemetry << [:event, :info, "driver.stopped", {uptime_sec: monotonic - @started_at}]
              begin
                telemetry << :stop
              rescue
                nil
              end
            end
          end

          def install_signal_traps
            %w[INT TERM].each do |sig|
              Signal.trap(sig) { stop }
            end
          rescue ArgumentError
            # Signal not available (e.g. tests in unusual envs); ignore.
          end

          def monotonic
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end

          def limits
            @config.limits || Carbuncle::Resolver::Shared::LIMITS_V0
          end

          def log_level
            @config.log_level || :info
          end

          def iterator_count
            @config.iterator_count || (Etc.nprocessors * DEFAULT_ITERATOR_FACTOR)
          end

          def workers_per_listener
            @config.workers_per_listener || DEFAULT_LISTENER_WORKERS_PER_LISTENER.call
          end

          def wl_cache_size
            @config.worker_local_size || DEFAULT_WL_CACHE_SIZE
          end

          def cache_size
            @config.cache_max_entries || DEFAULT_CACHE_SIZE
          end

          def refresh_interval
            @config.refresh_interval || 86400
          end

          def initial_snapshot
            @config.initial_snapshot
          end

          def root_hints
            @config.root_hints
          end

          def listen_specs
            @config.listen_specs # Array of {transport: :udp/:tcp, host:, port:}
          end
        end
      end
    end
  end
end
