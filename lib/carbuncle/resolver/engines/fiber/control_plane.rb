# frozen_string_literal: true

require "socket"
require "json"
require "fileutils"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 3 spec §6.10 — FiberEngine Control Plane (UDS + JSON-RPC 2.0).
        #
        # Runs as a fiber under the engine's reactor: it polls the listening
        # UNIXServer with wait_readable(0.5) so it notices engine shutdown, and
        # services each connection in its own fiber. All protocol logic
        # (auth / dispatch / set_config / masking) is delegated to
        # Shared::ControlPlane via a Backend that forwards to the engine.
        class ControlPlane
          SP = Carbuncle::Resolver::Shared::ControlPlane
          POLL_INTERVAL = 0.5
          GETS_TIMEOUT = 2.0
          # Connections served at once (Phase 6 spec C-5); more are closed on
          # accept. A constant: only an operator uses this socket.
          MAX_CONNECTIONS = 16

          # Backend protocol adapter (Shared::ControlPlane expects these). The
          # FiberEngine implements the side effects directly (same thread).
          class Backend
            def initialize(engine)
              @engine = engine
            end

            def reload_policy(_reason)
              @engine.reload_policy
            end

            def flush_cache
              @engine.flush_cache
            end

            def stats
              @engine.stats
            end

            def engine_info
              @engine.engine_info
            end

            def config_snapshot
              @engine.config_snapshot
            end
          end

          def initialize(engine:, socket_path:, token: nil)
            @engine = engine
            @socket_path = socket_path
            @token = token
            @server = nil
            @conns = 0
          end

          def run(task)
            FileUtils.rm_f(@socket_path)
            FileUtils.mkdir_p(File.dirname(@socket_path))
            @server = UNIXServer.new(@socket_path)
            begin
              File.chmod(0o660, @socket_path)
            rescue
              nil
            end
            backend = Backend.new(@engine)
            loop do
              break if @engine.stopped?
              begin
                next unless @server.wait_readable(POLL_INTERVAL)
              rescue IOError, Errno::EBADF
                break
              end
              conn = @server.accept_nonblock(exception: false)
              next if conn == :wait_readable || conn.nil?
              if @conns >= MAX_CONNECTIONS
                begin
                  conn.close
                rescue
                  nil
                end
                next
              end
              @conns += 1
              task.async do
                handle_conn(conn, backend)
              ensure
                @conns -= 1
              end
            rescue IOError, Errno::EBADF
              break
            end
          ensure
            close
          end

          def stop
            close
          end

          private

          def close
            begin
              @server&.close
            rescue
              nil
            end
            FileUtils.rm_f(@socket_path)
          end

          def handle_conn(conn, backend)
            pending = +"" # bytes read past a line, for the next one
            if @token
              auth_line = SP.gets_with_timeout(conn, GETS_TIMEOUT, pending)
              if auth_line.nil? || !SP.token_ok?(auth_line, @token)
                conn.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32001, message: "unauthorized"}, id: nil}))
                return
              end
            end
            line = SP.gets_with_timeout(conn, GETS_TIMEOUT, pending)
            return if line.nil?
            req = JSON.parse(line)
            reply = SP.handle_method(req, backend)
            conn.puts(JSON.generate(reply))
          rescue JSON::ParserError
            begin
              conn.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32700, message: "Parse error"}, id: nil}))
            rescue
              nil
            end
          rescue => e
            begin
              conn.puts(JSON.generate({jsonrpc: "2.0", error: {code: -32603, message: "Internal: #{e.class}"}, id: nil}))
            rescue
              nil
            end
          ensure
            begin
              conn.close
            rescue
              nil
            end
          end
        end
      end
    end
  end
end
