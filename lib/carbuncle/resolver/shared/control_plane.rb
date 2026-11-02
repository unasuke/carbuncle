# frozen_string_literal: true

require "json"
require "openssl"
require "securerandom"
require "fileutils"

module Carbuncle
  module Resolver
    module Shared
      # Phase 3 (ADR-031) — engine-agnostic Control Plane logic shared by the
      # RactorEngine (ControlPlaneRactor) and the FiberEngine (control fiber).
      #
      # The JSON-RPC 2.0 method dispatch, token auth, set_config diffing, secret
      # masking, and control-token generation all live here. Engine-specific
      # side effects (reload_policy / flush_cache / stats / get_config /
      # set_config / engine_info) are reached through a **backend protocol
      # object** so the same dispatch works whether the side effect is a Ractor
      # message send (RactorBackend) or a direct method call (the FiberEngine
      # passing itself).
      #
      # Backend protocol (duck):
      #   reload_policy(reason)  -> void   (fire-and-forget)
      #   flush_cache            -> void   (fire-and-forget)
      #   stats                  -> Hash   (normalized: includes :engine, :uptime_sec)
      #   engine_info            -> Hash   (includes :engine/:version/:contract_version/:uptime_sec)
      #   config_snapshot        -> Hash   (raw config for get_config / set_config diff)
      #
      # Error codes (Phase 2 §6.4): -32601 method not found, -32700 parse error,
      # -32603 internal, -32001 unauthorized, -32002 restart_required,
      # -32003 validation_failed, -32602 invalid params.
      module ControlPlane
        # Longest request line accepted (Phase 6 spec C-5). The control plane
        # serves an operator on a UNIX socket, so this is a constant.
        MAX_REQUEST_BYTES = 65_536

        module_function

        # Dispatch a parsed JSON-RPC request against a backend. Returns a Hash
        # ready for JSON.generate.
        # @param req [Hash] parsed JSON-RPC request ({"method"=>, "id"=>, "params"=>})
        # @param backend [#reload_policy, #flush_cache, #stats, #engine_info, #config_snapshot]
        def handle_method(req, backend)
          id = req["id"]
          case req["method"]
          when "reload_policy"
            backend.reload_policy("manual")
            {jsonrpc: "2.0", result: {accepted: true}, id: id}
          when "flush_cache"
            backend.flush_cache
            {jsonrpc: "2.0", result: {accepted: true}, id: id}
          when "stats"
            {jsonrpc: "2.0", result: backend.stats, id: id}
          when "engine_info"
            {jsonrpc: "2.0", result: backend.engine_info, id: id}
          when "get_config"
            {jsonrpc: "2.0", result: mask_secrets(backend.config_snapshot), id: id}
          when "set_config"
            params = req["params"] || {}
            new_config = params["config"]
            return {jsonrpc: "2.0", error: {code: -32602, message: "missing params.config"}, id: id} unless new_config.is_a?(Hash)
            process_set_config(new_config, backend.config_snapshot, id)
          else
            {jsonrpc: "2.0", error: {code: -32601, message: "Method not found"}, id: id}
          end
        end

        # Full-replace set_config, which only checks (Phase 6 spec F-2 /
        # ADR-074): nothing is applied without a restart. The payload must
        # build into a Config exactly as at startup — so a missing blocklist
        # file or a bad limit fails here with -32003 — and any top-level key
        # that differs from the running config yields -32002 restart_required.
        # Blocklist contents are refreshed by reload_policy, not by this.
        def process_set_config(new_config, current, id)
          candidate = deep_symbolize(new_config)
          begin
            build_config(candidate)
          rescue Carbuncle::Resolver::Shared::Config::ValidationError => e
            return {jsonrpc: "2.0", error: {code: -32003, message: "validation_failed", data: {errors: e.errors}}, id: id}
          rescue => e
            # Only the class: building reads the files the payload names, and
            # an exception's message may quote what it read (security review
            # of the F-2 commit). ValidationError messages are written not to.
            errors = [{path: "", message: e.class.name}]
            return {jsonrpc: "2.0", error: {code: -32003, message: "validation_failed", data: {errors: errors}}, id: id}
          end
          # control.token is masked on both sides: get_config's output or the
          # YAML on disk sent back as-is must show no difference, and the
          # token is generated at startup, not read from the config.
          diff_keys = deep_diff_keys(mask_secrets(current), mask_secrets(candidate))
          return {jsonrpc: "2.0", error: {code: -32002, message: "restart_required", data: {fields: diff_keys.map(&:to_s)}}, id: id} unless diff_keys.empty?
          {jsonrpc: "2.0", result: {accepted: true, applied: []}, id: id}
        end

        # Config.build reads the blocklists, which can take a while; on a
        # Thread, a fiber waiting on #value leaves the reactor running.
        def build_config(candidate)
          Thread.new do
            Thread.current.report_on_exception = false
            Carbuncle::Resolver::Shared::Config.validate!(candidate)
            Carbuncle::Resolver::Shared::Config.build(candidate)
          end.value
        end

        def deep_symbolize(obj)
          case obj
          when Hash then obj.transform_keys(&:to_sym).transform_values { |v| deep_symbolize(v) }
          when Array then obj.map { |v| deep_symbolize(v) }
          else obj
          end
        end

        # Top-level keys whose values differ between a and b (missing-on-either
        # -side counts as differing).
        def deep_diff_keys(a, b)
          keys = (a.keys + b.keys).uniq
          keys.reject { |k| a[k] == b[k] }
        end

        # Mask sensitive values in get_config output. Only control.token is
        # sensitive in Phase 2/3.
        def mask_secrets(cfg)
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

        # Read one newline-terminated line from `conn` within `timeout` seconds
        # for the whole line (Phase 6 spec C-5: the old IO.select bounded only
        # the first byte, and `gets` then waited forever) and at most
        # MAX_REQUEST_BYTES long. Bytes read past the newline stay in
        # `pending` for the next call: the auth line and the request usually
        # arrive in one segment, so callers pass the same buffer to both reads.
        # @return [String?] line including trailing "\n", or nil on
        #   timeout / EOF / overlong line / error
        def gets_with_timeout(conn, timeout, pending = +"")
          pending.force_encoding(Encoding::BINARY)
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
          loop do
            if (i = pending.index("\n"))
              return pending.slice!(0..i).force_encoding(Encoding::UTF_8)
            end
            return nil if pending.bytesize > MAX_REQUEST_BYTES
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            return nil if remaining <= 0
            ready, = IO.select([conn], nil, nil, remaining)
            return nil unless ready
            chunk = conn.read_nonblock(4096, exception: false)
            next if chunk == :wait_readable
            return nil if chunk.nil?
            pending << chunk
          end
        rescue IOError, SystemCallError
          nil
        end

        # Constant-time comparison of the auth header against the expected
        # token. Accepts a case-insensitive `auth:` prefix and exact-case
        # `Bearer ` keyword.
        def token_ok?(auth_line, token)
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

        # Generate a 64-char hex control token and persist it to `path` with
        # mode 0640 so the operator can read it (ADR-025). Without a path there
        # is no token and no authentication: the socket's permissions (0660 in
        # a 0750 directory, ADR-074) are the guard. A token kept only in memory
        # locked everyone out, since nobody could read it (Phase 6 spec F-3).
        # @param path [String, nil]
        # @return [String, nil] the token, or nil when authentication is off
        def generate_and_write_token(path)
          return nil if path.nil?
          token = SecureRandom.hex(32)
          begin
            FileUtils.mkdir_p(File.dirname(path))
            File.binwrite(path, token + "\n")
            begin
              File.chmod(0o640, path)
            rescue
              nil
            end
          rescue => e
            warn "[control] failed to write control token to #{path}: #{e.class}: #{e.message}"
          end
          token
        end

        # Backend wrapping RactorEngine's Ractors. Instantiated inside the
        # ControlPlaneRactor block (or by ControlPlaneRactor.handle_method for
        # tests). `stats` blocks on the current Ractor's inbox, matching the
        # pre-Phase-3 behavior exactly.
        class RactorBackend
          def initialize(policy_gate, cache, telemetry, engine_info, config_snapshot)
            @policy_gate = policy_gate
            @cache = cache
            @telemetry = telemetry
            @engine_info = engine_info
            @config_snapshot = config_snapshot
          end

          attr_reader :config_snapshot

          def reload_policy(reason)
            @policy_gate << [:reload, reason] if @policy_gate
          end

          def flush_cache
            @cache << [:flush] if @cache
          end

          def stats
            if @telemetry
              @telemetry << [:dump, ::Ractor.current]
              snapshot = ::Ractor.receive
              snapshot[:engine] = @engine_info[:engine]
              snapshot[:uptime_sec] = snapshot.delete(:_uptime_sec)
              snapshot
            else
              {engine: @engine_info[:engine], uptime_sec: 0.0}
            end
          end

          def engine_info
            uptime_sec = (Time.now.to_f * 1000 - @engine_info[:started_at_epoch_ms]) / 1000.0
            @engine_info.merge(uptime_sec: uptime_sec)
          end
        end
      end
    end
  end
end
