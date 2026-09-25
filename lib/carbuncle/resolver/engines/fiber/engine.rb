# frozen_string_literal: true

require "async"
require "socket"
require "etc"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 3 spec §6.1 / §6.8 / §10.1 — FiberEngine entrypoint.
        #
        # Single process, single event-loop thread, async gem reactor. Holds one
        # Pure::Cache::LRU (via Fiber::Cache), a single frozen policy snapshot
        # ref, plain-Hash stats counters (no lock — single thread), a telemetry
        # writer Thread, and one Control Plane fiber. Implements the Engines::Base
        # contract.
        #
        # NOTE: this module is named `Fiber`, which shadows the built-in
        # `::Fiber`. The `async` gem manages the scheduler for us, so we never
        # reference the built-in directly here; if you do, write `::Fiber`.
        class Engine < Engines::Base
          # Canonical engine name (telemetry `engine` column, stats, engine_info).
          NAME = "fiber"

          DEFAULT_CACHE_SIZE = 100_000

          attr_reader :config, :policy_snapshot, :cache, :telemetry, :adot

          # @param adot_port_for [#call, nil] test hook: where ADoT sends DoT
          #   for a given upstream address (Fiber::Adot::DEFAULT_PORT_FOR if nil)
          def initialize(config, adot_port_for: nil)
            super(config)
            @config = config
            @adot_port_for = adot_port_for
            @adot = nil
            @counters = Hash.new(0)
            @stopped = false
            @started_at = nil
            @started_at_epoch_ms = nil
            @policy_snapshot = config.initial_snapshot
            @cache = nil
            @telemetry = nil
            @iterator = nil
            @logger = nil
            @control = nil
            @sockets = [] # [[spec, socket, listener_id], ...]
          end

          # --- Engines::Base contract -------------------------------------

          def start
            @started_at = monotonic
            @started_at_epoch_ms = (Time.now.to_f * 1000).to_i
            @logger = Carbuncle::Resolver::Shared::JsonLogger.new(level: log_level, component: "fiber")
            @cache = Cache.new(capacity: cache_size)
            @adot = build_adot
            @iterator = Iterator.new(engine: self)
            @telemetry = Telemetry.new(db_path: telemetry_db_path, retention_days: telemetry_retention_days, engine_name: NAME)
            swept = @telemetry.start
            log(:info, "telemetry.finalize_swept", count: swept) if swept.positive?

            build_listen_sockets

            token = control_socket ? Carbuncle::Resolver::Shared::ControlPlane.generate_and_write_token(control_token_file) : nil
            @control = ControlPlane.new(engine: self, socket_path: control_socket, token: token) if control_socket

            install_signal_traps

            Async do |task|
              @sockets.each do |(spec, sock, lid)|
                tls_ctx = (spec[:transport] == :dot) ? dot_server_context(spec[:tls]) : nil
                listener = Listener.new(engine: self, id: lid, transport: spec[:transport], socket: sock, tls_context: tls_ctx)
                task.async { listener.run(task) }
              end
              # DoH binds inside the listener (async-http owns the endpoint), so
              # these are not in @sockets. ADR-055.
              doh_listen_specs.each do |spec|
                lid = "doh-#{spec[:host]}-#{spec[:port]}"
                listener = DohListener.new(engine: self, id: lid, host: spec[:host],
                  port: spec[:port], path: spec[:path], tls: spec[:tls])
                task.async { listener.run(task) }
              end
              @adot&.start(task)
              task.async { @control.run(task) } if @control
              task.async { refresh_loop } if should_refresh?
              log(:info, "driver.started", engine: NAME, listener_count: @sockets.size + doh_listen_specs.size)
            end

            log(:info, "driver.stopped", uptime_sec: monotonic - @started_at)
          ensure
            # ADoT spec §6.3.1: probes are already cut short by now; save the
            # state file, then close the pool.
            @adot&.shutdown
            @telemetry&.stop
          end

          def stop
            return if @stopped
            @stopped = true
            # Listener / control / refresh fibers poll #stopped? and self-close
            # in their own ensure blocks (in the reactor thread), so we avoid
            # closing fds across threads.
          end

          # Immediate snapshot Hash (Phase 1 flat-counter schema, minus the
          # Ractor-only :ractor_died). cache_size_estimated is computed live.
          def stats
            snap = @counters.dup
            snap[:cache_size_estimated] = @cache ? @cache.size : 0
            snap[:engine] = NAME
            snap[:uptime_sec] = @started_at ? (monotonic - @started_at) : 0.0
            snap.merge!(@adot.stats) if @adot
            snap
          end

          # Fire-and-forget: re-read the local blocklist/allowlist files and
          # swap the snapshot ref. No-op (keeps current) when no sources were
          # configured. ADR-032.
          def reload_policy
            @policy_snapshot = Carbuncle::Resolver::Shared::PolicyRefresh.reload(
              sources: @config.policy_sources,
              allowlist: @config.policy_allowlist,
              block_mode: @config.policy_block_mode || :nxdomain,
              prior: @policy_snapshot,
              logger: @logger
            )
          end

          def flush_cache
            @cache&.flush!
          end

          # --- accessors used by listener / iterator / control plane ------

          attr_reader :iterator

          def stopped?
            @stopped
          end

          def limits
            @config.limits || Carbuncle::Resolver::Shared::LIMITS_V0
          end

          def root_hints
            @config.root_hints
          end

          # DNSSEC trust anchors (Phase 4), loaded once from the configured
          # bootstrap file; nil when validation is disabled.
          def dnssec_enabled?
            @config.respond_to?(:dnssec) && @config.dnssec&.enabled?
          end

          def trust_anchors
            return nil unless dnssec_enabled?
            @trust_anchors ||= Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor.load_file(@config.dnssec.trust_anchor)
          end

          # RFC 6303 locally served zones (ADR-060). Test doubles that predate
          # the setting get the RFC default.
          def local_zones
            @config.respond_to?(:local_zones) ? @config.local_zones : Carbuncle::Resolver::Pure::LocalZones::DEFAULT
          end

          # Phase 5 DoT (ADR-044). Forwarding mode + the ordered upstream list.
          def forwarding?
            @config.respond_to?(:upstream) && @config.upstream&.forwarding? || false
          end

          def forwarders
            forwarding? ? @config.upstream.forwarders : [].freeze
          end

          # Phase 5 ADoT (RFC 9539): upstream.adot, iterative mode only.
          def adot_config
            upstream = @config.respond_to?(:upstream) ? @config.upstream : nil
            adot = upstream.respond_to?(:adot) ? upstream.adot : nil
            (adot&.enabled? && !upstream.forwarding?) ? adot : nil
          end

          # RFC 8198 aggressive negative cache (Phase 4); nil when DNSSEC off.
          def aggressive_cache
            return nil unless dnssec_enabled?
            @aggressive_cache ||= Carbuncle::Resolver::Pure::DNSSEC::AggressiveCache.new(capacity: 10_000)
          end

          def query_log
            @config.respond_to?(:query_log) ? @config.query_log : :blocked_only
          end

          # Public because DohListener builds its endpoint itself (ADR-055).
          # Same certificate as DoT, different ALPN, so the contexts cannot be
          # shared — memoised separately (§6.0).
          def doh_server_context(tls)
            @doh_server_context ||= Carbuncle::Resolver::Shared::Tls.build_server_context(
              cert_path: tls[:cert_path], key_path: tls[:key_path], chain_path: tls[:chain_path],
              alpn_protocols: ["h2", "http/1.1"]
            )
          end

          def incr(key)
            @counters[key] += 1
          end

          def log(level, name, **payload)
            @logger&.public_send(level, name, **payload)
          end

          def telemetry_event(level, name, payload)
            @logger&.public_send(level, name, **payload)
          end

          # DoT layer-2 counter (ADR-051). Timestamped here so the call sites
          # stay one-liners. Deliberately NOT routed through @logger: the paired
          # JSON event may be filtered out by logging.level (dot_handshake_ok is
          # debug), but the counter has to move regardless.
          # @param key [String] one of TelemetryDB::DOT_EVENTS
          def observe_dot(key)
            @telemetry&.observe_dot((Time.now.to_f * 1000).to_i, key)
          end

          # @param key [String] one of TelemetryDB::DOH_EVENTS
          def observe_doh(key)
            @telemetry&.observe_doh((Time.now.to_f * 1000).to_i, key)
          end

          # @param key [String] one of TelemetryDB::ADOT_EVENTS
          def observe_adot(key)
            @telemetry&.observe_adot((Time.now.to_f * 1000).to_i, key)
          end

          # engine_info for the Control Plane (mirrors the RactorEngine shape).
          def engine_info
            uptime_sec = @started_at_epoch_ms ? (Time.now.to_f * 1000 - @started_at_epoch_ms) / 1000.0 : 0.0
            {
              engine: NAME,
              version: Carbuncle::VERSION,
              contract_version: Carbuncle::Resolver::Shared::Contract::VERSION,
              started_at_epoch_ms: @started_at_epoch_ms,
              uptime_sec: uptime_sec
            }
          end

          # Raw config snapshot for get_config / set_config (token masked).
          def config_snapshot
            @config.raw.merge(control: {token: "******"})
          end

          private

          def build_adot
            adot = adot_config
            return nil unless adot
            options = {engine: self, limits: limits, state_path: adot.state_path}
            options[:port_for] = @adot_port_for if @adot_port_for
            Adot.new(**options)
          end

          # :doh specs never get a socket here — async-http binds them itself.
          def doh_listen_specs
            @doh_listen_specs ||= listen_specs.select { |spec| spec[:transport] == :doh }
          end

          def build_listen_sockets
            @sockets = listen_specs.reject { |spec| spec[:transport] == :doh }.map do |spec|
              sock = build_listen_socket(spec[:transport], spec[:host], spec[:port])
              listener_id = "#{spec[:transport]}-#{spec[:host]}-#{spec[:port]}"
              [spec, sock, listener_id]
            end
          end

          def build_listen_socket(transport, host, port)
            if transport == :udp
              family = host.include?(":") ? Socket::AF_INET6 : Socket::AF_INET
              s = UDPSocket.new(family)
              s.setsockopt(:SOCKET, :REUSEADDR, 1)
              s.bind(host, port)
              s
            else
              # :tcp and :dot both bind a TCPServer; :dot wraps accepted conns in
              # TLS in the listener (ADR-047).
              TCPServer.new(host, port)
            end
          end

          # Phase 5 DoT (ADR-047). Build the inbound DoT server SSLContext once at
          # startup from the single shared listen.tls block (cert/key paths). Cert
          # rotation requires a restart.
          def dot_server_context(tls)
            @dot_server_context ||= Carbuncle::Resolver::Shared::Tls.build_server_context(
              cert_path: tls[:cert_path], key_path: tls[:key_path], chain_path: tls[:chain_path]
            )
          end

          def should_refresh?
            refresh_interval > 0 && !@config.policy_sources.nil? && !@config.policy_sources.empty?
          end

          # Periodic local-file reload (ADR-032). Polls #stopped? each second so
          # shutdown is prompt even with a long refresh_interval.
          def refresh_loop
            interval = refresh_interval
            elapsed = 0
            until @stopped
              sleep 1
              elapsed += 1
              next if elapsed < interval
              elapsed = 0
              reload_policy
            end
          end

          def install_signal_traps
            %w[INT TERM].each do |sig|
              Signal.trap(sig) { stop }
            end
          rescue ArgumentError
            nil
          end

          def monotonic
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end

          def log_level
            @config.log_level || :info
          end

          def cache_size
            @config.cache_max_entries || DEFAULT_CACHE_SIZE
          end

          def refresh_interval
            @config.refresh_interval || 86400
          end

          def listen_specs
            @config.listen_specs
          end

          def telemetry_db_path
            @config.respond_to?(:telemetry_db_path) ? @config.telemetry_db_path : nil
          end

          def telemetry_retention_days
            @config.respond_to?(:telemetry_retention_days) ? @config.telemetry_retention_days : 30
          end

          def control_socket
            @config.respond_to?(:control_socket) ? @config.control_socket : nil
          end

          def control_token_file
            @config.respond_to?(:control_token_file) ? @config.control_token_file : nil
          end
        end
      end
    end
  end
end
