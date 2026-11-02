# frozen_string_literal: true

require "etc"
require "securerandom"
require "fileutils"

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
          # Canonical engine name (telemetry `engine` column, stats, engine_info).
          NAME = "ractor"

          DEFAULT_ITERATOR_FACTOR = 2
          DEFAULT_LISTENER_WORKERS_PER_LISTENER = -> { Etc.nprocessors * 4 }
          DEFAULT_WL_CACHE_SIZE = 1000
          DEFAULT_CACHE_SIZE = 100_000
          # How long a shutdown waits for the telemetry Ractor to write its
          # queued events.
          TELEMETRY_DRAIN_TIMEOUT_SEC = 2

          attr_reader :config

          # @param config [#engine, #listen, #limits, #policy, #cache] minimal
          #   structural duck. For Phase 1 we accept any value that responds to
          #   the attribute readers; a real Config loader is wired in §6.19.
          def initialize(config)
            super
            @config = config
            @ractors = {}
            @supervisor = nil
            @stop_reader, @stop_writer = IO.pipe
            @stopped = false
            @started_at = nil
            @telemetry_db = nil
            @telemetry_writer_queue = nil
            @stats_snapshot_queue = nil
            @telemetry_router_thread = nil
            @telemetry_writer_thread = nil
          end

          def start
            @started_at = monotonic
            db_path = telemetry_db_path
            if db_path
              @telemetry_db = Carbuncle::Resolver::Shared::TelemetryDB.new(
                path: db_path,
                retention_days: telemetry_retention_days
              )
              @telemetry_writer_queue = Queue.new
              @stats_snapshot_queue = Queue.new
            end
            telemetry = Carbuncle::Resolver::Engines::Ractor::TelemetryRactor.spawn(
              level: log_level,
              db_enabled: !@telemetry_db.nil?,
              main_ractor: @telemetry_db.nil? ? nil : ::Ractor.current
            )
            @ractors[:telemetry] = telemetry
            # Finalize the backlog of closed-but-provisional hours synchronously
            # on the main thread, before start_telemetry_threads spawns the
            # writer Thread that will own @telemetry_db.
            if @telemetry_db
              swept = @telemetry_db.finalize_stale_provisional(Time.now)
              telemetry << [:event, :info, "telemetry.finalize_swept", {count: swept}] if swept > 0
            end
            start_telemetry_threads if @telemetry_db

            fetch_limiter = Carbuncle::Resolver::Engines::Ractor::FetchLimiter.spawn(
              limit: limits.per_ns_inflight,
              telemetry: telemetry
            )
            @ractors[:fetch_limiter] = fetch_limiter

            cache = Carbuncle::Resolver::Engines::Ractor::CacheRactor.spawn(
              capacity: cache_size,
              telemetry: telemetry
            )
            @ractors[:cache] = cache

            policy_gate = Carbuncle::Resolver::Engines::Ractor::PolicyGateRactor.spawn(
              initial_snapshot: initial_snapshot,
              refresh_interval: refresh_interval,
              reload_sources: policy_reload_sources,
              reload_allowlist: policy_reload_allowlist,
              reload_block_mode: policy_reload_block_mode,
              max_file_bytes: limits.policy_max_file_bytes
            )
            @ractors[:policy_gate] = policy_gate

            validators = Carbuncle::Resolver::Engines::Ractor::ValidatorPool.spawn
            @ractors[:validators] = validators
            trust_anchors = load_trust_anchors

            listeners_by_id = {}
            @ractors[:listeners] = listeners_by_id

            dot_forwarders = forwarders
            iterators = Array.new(iterator_count) do |i|
              Carbuncle::Resolver::Engines::Ractor::Iterator.spawn(
                id: i,
                limits: limits,
                root_hints: root_hints,
                cache: cache,
                fetch_limiter: fetch_limiter,
                telemetry: telemetry,
                initial_snapshot: initial_snapshot,
                wl_capacity: wl_cache_size,
                validators: validators.ractors,
                trust_anchors: trust_anchors,
                forwarders: dot_forwarders,
                local_zones: local_zones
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
                  rate_limit_burst: limits.per_client_burst,
                  query_log: query_log,
                  tls: spec[:tls], # Phase 5 DoT: {cert_path:, key_path:} for :dot, else nil
                  handshake_timeout_ms: limits.dot_listener_handshake_timeout_ms,
                  idle_timeout_ms: (spec[:transport] == :dot) ? limits.dot_listener_idle_timeout_ms : limits.tcp_listener_idle_timeout_ms,
                  limits: limits
                )
                listeners_by_id[listener_id] = l
                iterators.each { |r| r << [:register_listener, listener_id, l] }
              end
            end

            # Phase 2 spec §6.3 — Control Plane (Q3 / Q4 / Q5).
            if control_socket
              token = generate_and_write_control_token
              @control_token = token
              control_plane = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.spawn(
                socket_path: control_socket,
                policy_gate: policy_gate,
                cache: cache,
                telemetry: telemetry,
                token: token,
                engine_info: {
                  engine: NAME,
                  version: Carbuncle::VERSION,
                  contract_version: Carbuncle::Resolver::Shared::Contract::VERSION,
                  started_at_epoch_ms: (Time.now.to_f * 1000).to_i
                },
                config_snapshot: Carbuncle::Resolver::Shared::ControlPlane.mask_secrets(@config.raw)
              )
              @ractors[:control_plane] = control_plane
            end

            telemetry << [:event, :info, "driver.started", {
              engine: NAME,
              iterator_count: iterators.size,
              listener_count: listeners_by_id.size
            }]
            # ADR-073: the Supervisor is never started, so a Ractor that dies is
            # not respawned. Say so once rather than let it look supervised.
            telemetry << [:event, :warn, "driver.ractor_unsupervised", {}]

            install_signal_traps
            # Wait on a pipe, not a Queue. When this runs on the main thread
            # (exe/carbuncle-resolver) with no telemetry DB, it is the only
            # thread in the main Ractor, and Ruby kills the process with "No
            # live threads left. Deadlock?" once every thread is in Queue#pop
            # or similar: a signal trap does not count as something that could
            # wake it. A thread blocked in IO is not counted that way. Queue#pop
            # with a timeout would also avoid the check, but a trap does not
            # interrupt it, so a stop would wait for the timeout.
            # "h" is a SIGHUP: this engine cannot re-read the trust anchor
            # (ADR-066), so say so and keep waiting. Anything else is a stop.
            while @stop_reader.read(1) == "h"
              telemetry << [:event, :warn, "driver.reload_unsupported", {}]
            end
            shutdown_sequence
          end

          def stop
            return if @stopped
            @stopped = true
            @stop_writer.write_nonblock(".", exception: false)
          end

          def stats
            return {} if @ractors[:telemetry].nil?
            @ractors[:telemetry] << [:dump, ::Ractor.current]
            snap = if @stats_snapshot_queue
              # Router Thread drains the main Ractor inbox; the snapshot is
              # routed here via the queue.
              @stats_snapshot_queue.pop
            else
              # No router Thread (db disabled) — direct receive on main inbox.
              ::Ractor.receive
            end
            snap[:engine] = NAME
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

          # Phase 2 / ADR-026 — main Ractor owns TelemetryDB. Ruby 4.0.4
          # removed Ractor.yield, so TelemetryRactor pushes :db_write etc to
          # the main Ractor's inbox via `<<`. Two helper Threads on the main
          # Ractor split the work:
          #
          #   router_thread — reads main inbox with Ractor.receive, splits by
          #                   type: stats snapshots go to @stats_snapshot_queue,
          #                   :db_write / :rollup / :sweep go to the writer
          #                   queue.
          #   writer_thread — drains the writer queue and calls TelemetryDB
          #                   methods (which are not Ractor-safe in sqlite3
          #                   2.9.4 — P2-S1).
          def start_telemetry_threads
            writer_queue = @telemetry_writer_queue
            stats_queue = @stats_snapshot_queue
            db = @telemetry_db
            @telemetry_router_thread = Thread.new(writer_queue, stats_queue) do |wq, sq|
              loop do
                msg = ::Ractor.receive
                break if msg == :__router_stop__
                if msg.is_a?(Array) && [:db_write, :rollup, :sweep, :finalize_sweep].include?(msg.first)
                  wq << msg
                elsif msg.is_a?(Hash) && msg.key?(:_uptime_sec)
                  sq << msg
                  # Unknown shapes are dropped silently; they would otherwise
                  # accumulate in the queues and never be drained.
                end
              rescue => e
                warn "[telemetry router] #{e.class}: #{e.message}"
              end
            end
            @telemetry_writer_thread = Thread.new(writer_queue, db) do |q, database|
              loop do
                msg = q.pop
                break if msg == :__writer_stop__
                begin
                  case msg.first
                  when :db_write then database.insert_query(msg[1])
                  when :rollup
                    skipped = msg[5] || {}
                    database.rollup_hour(msg[1], provisional: msg[2], engine: NAME, extra_dnssec: msg[3] || {}, extra_dot: msg[4] || {},
                      extra_total: skipped[:total] || 0, extra_cached: skipped[:cached] || 0,
                      extra_latency_sum_ms: skipped[:latency_sum_ms] || 0)
                  when :finalize_sweep then database.finalize_stale_provisional(Time.now)
                  when :sweep then database.drop_old_partitions(Time.now)
                  end
                rescue => e
                  warn "[telemetry writer] #{e.class}: #{e.message}"
                end
              end
            end
          end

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
            if @ractors[:control_plane]
              begin
                @ractors[:control_plane] << :stop
              rescue
                nil
              end
            end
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
              # Let it write what is queued (driver.stopped included) before
              # the process exits and takes the Ractor with it. Done before
              # shutdown_telemetry_threads so the router still takes anything
              # it relays on the way out.
              wait_for_ractor(telemetry, TELEMETRY_DRAIN_TIMEOUT_SEC)
            end
            shutdown_telemetry_threads
            @telemetry_db&.close
          end

          # Ractor#join has no timeout, and a wedged Ractor must not hang the
          # shutdown, so join it from a Thread and wait for that instead.
          def wait_for_ractor(ractor, timeout)
            waiter = Thread.new do
              ractor.join
            rescue
              nil
            end
            waiter.join(timeout)
          end

          def shutdown_telemetry_threads
            if @telemetry_router_thread
              # Send a stop sentinel into our own inbox so the router loop
              # picks it up the next time it Ractor.receives.
              begin
                ::Ractor.current << :__router_stop__
              rescue
                nil
              end
              begin
                @telemetry_router_thread.join(2)
              rescue
                nil
              end
              @telemetry_router_thread = nil
            end
            if @telemetry_writer_thread && @telemetry_writer_queue
              @telemetry_writer_queue << :__writer_stop__
              begin
                @telemetry_writer_thread.join(2)
              rescue
                nil
              end
              @telemetry_writer_thread = nil
            end
          end

          def install_signal_traps
            %w[INT TERM].each do |sig|
              Signal.trap(sig) { stop }
            end
            # SIGHUP's default action would end the process; turn it into a
            # warning instead (ADR-066: only the FiberEngine reloads anchors).
            Signal.trap("HUP") { @stop_writer.write_nonblock("h", exception: false) }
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

          # Phase 3 (ADR-032): blocklist refresh inputs. nil when the Config was
          # built directly with an in-memory snapshot (most tests) — then
          # PolicyGateRactor keeps its pre-Phase-3 re-broadcast behavior.
          def policy_reload_sources
            @config.respond_to?(:policy_sources) ? @config.policy_sources : nil
          end

          def policy_reload_allowlist
            @config.respond_to?(:policy_allowlist) ? @config.policy_allowlist : nil
          end

          def policy_reload_block_mode
            @config.respond_to?(:policy_block_mode) ? @config.policy_block_mode : nil
          end

          def root_hints
            @config.root_hints
          end

          # Phase 5 DoT (ADR-044). Ordered DoT upstreams when forwarding mode is
          # on, else []. Config::Forwarder Data objects are frozen/shareable so
          # they can be handed to each Iterator Ractor.
          # RFC 6303 locally served zones (ADR-060). Test doubles that predate
          # the setting get the RFC default.
          def local_zones
            @config.respond_to?(:local_zones) ? @config.local_zones : Carbuncle::Resolver::Pure::LocalZones::DEFAULT
          end

          def forwarders
            up = @config.respond_to?(:upstream) ? @config.upstream : nil
            up&.forwarding? ? up.forwarders : [].freeze
          end

          # DNSSEC bootstrap trust anchors (Phase 4), or nil when disabled. The
          # parsed Anchors are frozen/shareable so they can be handed to each
          # Iterator Ractor.
          def load_trust_anchors
            d = @config.respond_to?(:dnssec) ? @config.dnssec : nil
            return nil unless d&.enabled?
            Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor.load_file(d.trust_anchor)
          end

          def listen_specs
            @config.listen_specs # Array of {transport: :udp/:tcp, host:, port:}
          end

          def telemetry_db_path
            @config.respond_to?(:telemetry_db_path) ? @config.telemetry_db_path : nil
          end

          def telemetry_retention_days
            @config.respond_to?(:telemetry_retention_days) ? @config.telemetry_retention_days : 30
          end

          def query_log
            @config.respond_to?(:query_log) ? @config.query_log : :blocked_only
          end

          def control_token_file
            @config.respond_to?(:control_token_file) ? @config.control_token_file : nil
          end

          def control_socket
            @config.respond_to?(:control_socket) ? @config.control_socket : nil
          end

          # Phase 2 spec §6.3 / ADR-025 — generate + persist the control token.
          # Phase 3 (ADR-031): the implementation moved to
          # Shared::ControlPlane.generate_and_write_token so both engines share
          # it. A nil control_token_file means no token and no authentication
          # (ADR-074).
          # @return [String, nil]
          def generate_and_write_control_token
            path = @config.respond_to?(:control_token_file) ? @config.control_token_file : nil
            Carbuncle::Resolver::Shared::ControlPlane.generate_and_write_token(path)
          end
        end
      end
    end
  end
end
