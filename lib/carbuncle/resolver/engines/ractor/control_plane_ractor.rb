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
          HOT_RELOADABLE = %i[policy logging telemetry].freeze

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
            engine_info ||= {engine: "ractor", version: Carbuncle::VERSION, contract_version: Carbuncle::Resolver::Shared::Contract::VERSION, started_at_epoch_ms: (Time.now.to_f * 1000).to_i}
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
                    if tok
                      auth_line = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.gets_with_timeout(conn, 2.0)
                      if auth_line.nil? || !Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.token_ok?(auth_line, tok)
                        conn.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32001, message: "unauthorized"}, id: nil}))
                        next
                      end
                    end
                    line = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor.gets_with_timeout(conn, 2.0)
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

          # Read one newline-terminated line from `conn`, but give up after
          # `timeout` seconds with no data — a Ractor blocking on `gets`
          # cannot be stopped from outside.
          # @return [String?] line including the trailing "\n", or nil on
          #   timeout / EOF / error.
          def self.gets_with_timeout(conn, timeout)
            ready, = IO.select([conn], nil, nil, timeout)
            return nil unless ready
            conn.gets
          rescue
            nil
          end

          # Constant-time comparison of the auth header against the expected
          # token. Accepts case-insensitive `auth:` prefix and exact-case
          # `Bearer ` keyword. Token is a literal hex string.
          # @param auth_line [String]
          # @param token [String]
          # @return [Boolean]
          def self.token_ok?(auth_line, token)
            line = auth_line.to_s.chomp
            return false unless line.downcase.start_with?("auth:")
            payload = line.split(":", 2).last.to_s.strip
            return false unless payload.start_with?("Bearer ")
            presented = payload.sub("Bearer ", "")
            return false if presented.bytesize != token.bytesize
            OpenSSL.fixed_length_secure_compare(presented, token)
          rescue
            false
          end

          def self.handle_method(req, policy_gate, cache, telemetry, engine_info, config_snapshot)
            id = req["id"]
            case req["method"]
            when "reload_policy"
              policy_gate << [:reload, "manual"] if policy_gate
              {jsonrpc: "2.0", result: {accepted: true}, id: id}
            when "flush_cache"
              cache << [:flush] if cache
              {jsonrpc: "2.0", result: {accepted: true}, id: id}
            when "stats"
              if telemetry
                telemetry << [:dump, ::Ractor.current]
                snapshot = ::Ractor.receive
                # Normalize to the openapi.yaml stats shape (mirrors
                # Engine#stats): expose `engine` from engine_info and rename
                # the Telemetry Ractor's internal :_uptime_sec key.
                snapshot[:engine] = engine_info[:engine]
                snapshot[:uptime_sec] = snapshot.delete(:_uptime_sec)
                {jsonrpc: "2.0", result: snapshot, id: id}
              else
                {jsonrpc: "2.0", result: {engine: engine_info[:engine], uptime_sec: 0.0}, id: id}
              end
            when "engine_info"
              uptime_sec = (Time.now.to_f * 1000 - engine_info[:started_at_epoch_ms]) / 1000.0
              {jsonrpc: "2.0", result: engine_info.merge(uptime_sec: uptime_sec), id: id}
            when "get_config"
              {jsonrpc: "2.0", result: mask_secrets(config_snapshot), id: id}
            when "set_config"
              params = req["params"] || {}
              new_config = params["config"]
              return {jsonrpc: "2.0", error: {code: -32602, message: "missing params.config"}, id: id} unless new_config.is_a?(Hash)
              process_set_config(new_config, config_snapshot, policy_gate, id)
            else
              {jsonrpc: "2.0", error: {code: -32601, message: "Method not found"}, id: id}
            end
          end

          # Phase 2 §6.3 set_config — full-replace semantics, deep-diff to
          # decide hot-reloadable vs restart_required. Phase 2 frozen scope:
          # only `policy.*` triggers a real reload; `logging.*` /
          # `telemetry.retention_days` are accepted as no-op at this layer
          # (they need carrier wiring in the surrounding Engine and that
          # arrives in a follow-up commit).
          def self.process_set_config(new_config, current, policy_gate, id)
            begin
              Carbuncle::Resolver::Shared::Config.validate!(deep_symbolize(new_config))
            rescue Carbuncle::Resolver::Shared::Config::ValidationError => e
              return {jsonrpc: "2.0", error: {code: -32003, message: "validation_failed", data: {errors: e.errors}}, id: id}
            end
            diff_keys = deep_diff_keys(current, deep_symbolize(new_config))
            bad = diff_keys.reject { |k| HOT_RELOADABLE.include?(k) }
            return {jsonrpc: "2.0", error: {code: -32002, message: "restart_required", data: {fields: bad.map(&:to_s)}}, id: id} unless bad.empty?
            # Apply: trigger policy reload if policy section changed
            policy_gate << [:reload, "set_config"] if diff_keys.include?(:policy) && policy_gate
            {jsonrpc: "2.0", result: {accepted: true, applied: diff_keys.map(&:to_s)}, id: id}
          end

          def self.deep_symbolize(obj)
            case obj
            when Hash then obj.transform_keys(&:to_sym).transform_values { |v| deep_symbolize(v) }
            when Array then obj.map { |v| deep_symbolize(v) }
            else obj
            end
          end

          # Returns the set of top-level keys whose values differ between a
          # and b (treating missing-on-either-side as differing).
          def self.deep_diff_keys(a, b)
            keys = (a.keys + b.keys).uniq
            keys.reject { |k| a[k] == b[k] }
          end

          # Mask sensitive values in get_config output. Only the control.token
          # field is sensitive in Phase 2.
          def self.mask_secrets(cfg)
            return cfg unless cfg.is_a?(Hash)
            ctrl = cfg[:control] || cfg["control"]
            return cfg unless ctrl
            masked = cfg.dup
            ctrl_key = cfg.key?(:control) ? :control : "control"
            masked_ctrl = ctrl.dup
            if masked_ctrl.key?(:token)
              masked_ctrl[:token] = "******"
            elsif masked_ctrl.key?("token")
              masked_ctrl["token"] = "******"
            end
            masked[ctrl_key] = masked_ctrl
            masked
          end
        end
      end
    end
  end
end
