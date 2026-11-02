# frozen_string_literal: true

require "socket"
require "json"
require "fileutils"
require "openssl"

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.20 (Q25) — Unix domain socket + JSON-RPC 2.0.
        # Phase 2 spec §6.3 / §6.4 (Q3 / Q4 / Q5) — adds token auth + the
        # remaining 3 methods (get_config / set_config / engine_info).
        #
        # Protocol (line-delimited JSON-RPC 2.0 over UDS):
        #
        #   auth: Bearer <hex32>\n      (optional first line when token is set)
        #   {"jsonrpc":"2.0","method":"<m>","id":N}\n
        #
        # Methods (Phase 2 complete set, contract_version 1):
        #   reload_policy, flush_cache, stats, get_config, set_config, engine_info
        #
        # Error codes (Phase 2 §6.4):
        #   -32601 method not found (JSON-RPC standard)
        #   -32700 parse error (JSON-RPC standard)
        #   -32603 internal error (JSON-RPC standard)
        #   -32001 unauthorized                — auth header missing / token mismatch
        #   -32002 restart_required            — set_config touched a non-hot-reloadable field
        #   -32003 validation_failed           — set_config payload failed Config::Schema.validate!
        #
        # Stop semantics: Ruby 4.0.4 has no Ractor.receive(timeout:) and no
        # Ractor.receive_if, so the Ractor's main loop blocks on IO.select +
        # accept_nonblock. A dedicated stopper Thread inside the Ractor calls
        # Ractor.receive (blocking) and closes the server socket on :stop;
        # the main loop's IO.select / accept then breaks out on IOError.
        module ControlPlaneRactor
          # Phase 3 (ADR-031): the dispatch / auth / set_config / masking logic
          # moved to Shared::ControlPlane so the FiberEngine control fiber can
          # reuse it. The methods below remain as thin delegators preserving the
          # pre-Phase-3 signatures (exercised directly by test/control/*).
          HOT_RELOADABLE = Carbuncle::Resolver::Shared::ControlPlane::HOT_RELOADABLE

          # @param socket_path [String]
          # @param policy_gate [::Ractor?]
          # @param cache [::Ractor?]
          # @param telemetry [::Ractor?]
          # @param token [String?] 64-char hex (SecureRandom.hex(32)); nil
          #   means auth is disabled (development / Phase 1 backwards-compat).
          # @param engine_info [Hash] static engine identity ({engine:, version:,
          #   contract_version:, started_at_epoch_ms:}). uptime is computed at
          #   request time from started_at_epoch_ms.
          # @param config_snapshot [Hash?] frozen Config.raw Hash for
          #   get_config / set_config. May be nil in Phase 1 callers.
          # @return [::Ractor]
          def self.spawn(socket_path:, policy_gate:, cache:, telemetry:, token: nil, engine_info: nil, config_snapshot: nil)
            engine_info ||= {engine: Carbuncle::Resolver::Engines::Ractor::Engine::NAME, version: Carbuncle::VERSION, contract_version: Carbuncle::Resolver::Shared::Contract::VERSION, started_at_epoch_ms: (Time.now.to_f * 1000).to_i}
            engine_info = engine_info.transform_keys(&:to_sym).freeze
            config_snapshot = (config_snapshot || {}).freeze

            ::Ractor.new(socket_path, policy_gate, cache, telemetry, token, engine_info, config_snapshot, name: "control_plane") do |path, pg, ca, tel, tok, einfo, cfg|
              FileUtils.rm_f(path)
              FileUtils.mkdir_p(File.dirname(path))
              server = UNIXServer.new(path)
              File.chmod(0o660, path)

              stopper = Thread.new(server) do |s|
                msg = ::Ractor.receive
                if msg == :stop
                  begin
                    s.close
                  rescue
                    nil
                  end
                end
              end

              begin
                loop do
                  begin
                    ready, = IO.select([server], nil, nil, 0.5)
                  rescue IOError
                    break
                  end
                  next unless ready

                  conn = nil
                  req = nil
                  begin
                    conn = server.accept_nonblock(exception: false)
                    next if conn == :wait_readable || conn.nil?
                    # Token check (Phase 2 §6.3 / ADR-025): optional first
                    # line `auth: Bearer <hex>`. If token is configured, the
                    # line must be present and match. We bound the read with
                    # IO.select so a client that connects and goes silent does
                    # not lock up the server.
                    pending = +"" # bytes read past a line, for the next one
                    if tok
                      auth_line = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.gets_with_timeout(conn, 2.0, pending)
                      if auth_line.nil? || !Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.token_ok?(auth_line, tok)
                        conn.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32001, message: "unauthorized"}, id: nil}))
                        next
                      end
                    end
                    line = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.gets_with_timeout(conn, 2.0, pending)
                    if line.nil?
                      next
                    end
                    req = JSON.parse(line)
                    reply = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.handle_method(req, pg, ca, tel, einfo, cfg)
                    conn.puts(JSON.generate(reply))
                  rescue IOError, Errno::EBADF
                    break
                  rescue JSON::ParserError
                    conn&.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32700, message: "Parse error"}, id: nil}))
                  rescue => e
                    conn&.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32603, message: "Internal: #{e.class}"}, id: req && req["id"]}))
                  ensure
                    begin
                      conn&.close
                    rescue
                      nil
                    end
                  end
                end
              ensure
                begin
                  stopper&.kill
                rescue
                  nil
                end
                begin
                  server.close
                rescue
                  nil
                end
                FileUtils.rm_f(path)
              end
            end
          end

          # Thin delegators to Shared::ControlPlane (ADR-031). Signatures match
          # the pre-Phase-3 API so test/control/* keeps calling these directly.

          def self.gets_with_timeout(conn, timeout, pending = +"")
            Carbuncle::Resolver::Shared::ControlPlane.gets_with_timeout(conn, timeout, pending)
          end

          def self.token_ok?(auth_line, token)
            Carbuncle::Resolver::Shared::ControlPlane.token_ok?(auth_line, token)
          end

          # Build a RactorBackend from the raw Ractor refs + engine_info/config
          # and dispatch through the shared handler. Preserves the historical
          # 6-arg signature.
          def self.handle_method(req, policy_gate, cache, telemetry, engine_info, config_snapshot)
            backend = Carbuncle::Resolver::Shared::ControlPlane::RactorBackend.new(
              policy_gate, cache, telemetry, engine_info, config_snapshot
            )
            Carbuncle::Resolver::Shared::ControlPlane.handle_method(req, backend)
          end
        end
      end
    end
  end
end
