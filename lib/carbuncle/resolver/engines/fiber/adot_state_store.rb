# frozen_string_literal: true

require "json"
require "ipaddr"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # The ADoT per-server state file (ADoT spec §4.3). RFC 9539 §4.5 keeps
        # status / initiated / completed / last_response across restarts.
        #
        # The file is a cache: anything wrong with it (missing, unreadable,
        # corrupt, unknown version) means starting empty, never refusing to
        # start. Writes go to `<path>.tmp` and are renamed into place so a crash
        # mid-write leaves the previous file intact.
        class AdotStateStore
          A = Carbuncle::Resolver::Pure::Adot
          VERSION = 1

          attr_reader :path

          # @param log [#call] ->(level, event, **payload)
          def initialize(path:, max_servers:, log:)
            @path = path
            @max_servers = max_servers
            @log = log
          end

          # @return [Array<Array(String, Pure::Adot::Record)>] oldest first
          def load
            return [] unless File.exist?(@path)
            doc = JSON.parse(File.read(@path))
            raise ArgumentError, "unsupported version #{doc["version"].inspect}" unless doc.is_a?(Hash) && doc["version"] == VERSION
            servers = doc["servers"]
            raise ArgumentError, "servers is not an object" unless servers.is_a?(Hash)
            entries = servers.filter_map { |ip, transports| parse_entry(ip, transports) }
            entries.last(@max_servers)
          rescue => e
            @log.call(:warn, "iterator.adot_state_load_failed", path: @path, reason: "#{e.class}: #{e.message}")
            []
          end

          # @param entries [Enumerable<Array(String, Pure::Adot::Record)>] oldest first
          # @return [Boolean] whether the file was written
          def save(entries)
            servers = {}
            entries.each do |ip, record|
              next if record.status.nil?
              servers[ip] = {"dot" => {
                "status" => record.status.to_s, "initiated" => record.initiated,
                "completed" => record.completed, "last_response" => record.last_response
              }}
            end
            tmp = "#{@path}.tmp"
            File.write(tmp, JSON.generate({"version" => VERSION, "servers" => servers}))
            File.rename(tmp, @path)
            true
          rescue => e
            @log.call(:warn, "iterator.adot_state_save_failed", path: @path, reason: "#{e.class}: #{e.message}")
            false
          end

          private

          # One entry, or nil when anything about it is off (it is dropped, the
          # rest of the file still loads).
          def parse_entry(ip, transports)
            addr = IPAddr.new(ip)
            dot = transports.is_a?(Hash) ? transports["dot"] : nil
            return nil unless dot.is_a?(Hash)
            status = dot["status"]
            return nil unless status.is_a?(String) && A::STATUSES.include?(status.to_sym)
            times = %w[initiated completed last_response].map { |k| dot[k] }
            return nil unless times.all? { |t| t.nil? || t.is_a?(Integer) }
            [addr.to_s, A::Record.new(status: status.to_sym, initiated: times[0], completed: times[1], last_response: times[2])]
          rescue IPAddr::Error
            nil
          end
        end
      end
    end
  end
end
