# frozen_string_literal: true

require "socket"
require "json"
require "fileutils"

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.20 (Q25) — Unix domain socket + JSON-RPC 2.0,
        # exposing reload_policy / flush_cache / stats. Token auth and the
        # remaining 3 methods (get_config / set_config / engine_info) land in
        # Phase 2.
        #
        # Protocol (line-delimited JSON-RPC 2.0 over UDS):
        #   {"jsonrpc":"2.0","method":"reload_policy","id":1}
        #   {"jsonrpc":"2.0","method":"flush_cache","id":2}
        #   {"jsonrpc":"2.0","method":"stats","id":3}
        module ControlPlaneRactor
          # @param socket_path [String]
          # @param policy_gate [::Ractor]
          # @param cache [::Ractor]
          # @param telemetry [::Ractor]
          # @return [::Ractor]
          def self.spawn(socket_path:, policy_gate:, cache:, telemetry:)
            ::Ractor.new(socket_path, policy_gate, cache, telemetry, name: "control_plane") do |path, pg, ca, tel|
              FileUtils.rm_f(path)
              FileUtils.mkdir_p(File.dirname(path))
              server = UNIXServer.new(path)
              File.chmod(0o660, path)

              loop do
                ready, = IO.select([server], nil, nil, 0.2)
                begin
                  msg = ::Ractor.receive_if { |m| m == :stop }
                  break if msg == :stop
                rescue ::Ractor::ClosedError, ThreadError
                  # empty inbox; carry on
                end
                next unless ready

                begin
                  conn = server.accept_nonblock(exception: false)
                  next if conn == :wait_readable || conn.nil?
                  line = conn.gets
                  if line.nil?
                    begin
                      conn.close
                    rescue
                      nil
                    end
                    next
                  end
                  req = JSON.parse(line)
                  reply = handle_method(req, pg, ca, tel)
                  conn.puts(JSON.generate(reply))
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

              begin
                server.close
              rescue
                nil
              end
              FileUtils.rm_f(path)
            end
          end

          def self.handle_method(req, policy_gate, cache, telemetry)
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
                {jsonrpc: "2.0", result: snapshot, id: id}
              else
                {jsonrpc: "2.0", result: {}, id: id}
              end
            else
              {jsonrpc: "2.0", error: {code: -32601, message: "Method not found"}, id: id}
            end
          end
        end
      end
    end
  end
end
