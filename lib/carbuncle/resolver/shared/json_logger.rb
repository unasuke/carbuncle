# frozen_string_literal: true

require "json"
require "logger"
require "time"

module Carbuncle
  module Resolver
    module Shared
      class JsonLogger
        LEVELS = {
          debug: Logger::DEBUG,
          info: Logger::INFO,
          warn: Logger::WARN,
          error: Logger::ERROR
        }.freeze

        SEVERITY_LABELS = {
          Logger::DEBUG => "debug",
          Logger::INFO => "info",
          Logger::WARN => "warn",
          Logger::ERROR => "error",
          Logger::FATAL => "error",
          Logger::UNKNOWN => "info"
        }.freeze

        attr_reader :component, :io, :level

        def initialize(io: $stdout, level: :info, component: "carbuncle")
          @io = io
          # Under systemd, stdout is a socket to journald, and Ruby buffers an
          # IO that is not a terminal: lines would reach the journal only in
          # ~8 KB batches, and whatever was buffered would be lost if the
          # process died. Set it here rather than in exe/: each Ractor has its
          # own $stdout, and the Ractor engine logs from inside TelemetryRactor.
          io.sync = true
          @level = level
          @component = component
          @logger = Logger.new(io, level: LEVELS.fetch(level))
          @logger.formatter = method(:format_entry)
        end

        def debug(event, **payload)
          @logger.debug { encode(event, payload) }
        end

        def info(event, **payload)
          @logger.info { encode(event, payload) }
        end

        def warn(event, **payload)
          @logger.warn { encode(event, payload) }
        end

        def error(event, **payload)
          @logger.error { encode(event, payload) }
        end

        def with(component:)
          self.class.new(io: @io, level: @level, component: component)
        end

        private

        def encode(event, payload)
          [event, payload]
        end

        def format_entry(severity, time, _progname, msg)
          event, payload = msg
          severity_int = Logger.const_get(severity)
          line = {
            ts: time.utc.strftime("%Y-%m-%dT%H:%M:%S.%3NZ"),
            level: SEVERITY_LABELS.fetch(severity_int, severity.downcase),
            component: @component,
            event: event.to_s,
            payload: payload || {}
          }
          "#{JSON.generate(line)}\n"
        end
      end
    end
  end
end
