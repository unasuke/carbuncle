# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.7 / Q7 / Q41.
        # Ruby 4.0.4 supports Ractor.select(*ractors) for normal/exception
        # termination (verified by P1-S2). When a monitored Ractor dies the
        # Supervisor immediately respawns it via the supplied spec proc;
        # if the same role dies > 3 times in 60 seconds the Supervisor itself
        # raises so that systemd Restart=on-failure takes over (Q41).
        class Supervisor
          MAX_RESTARTS_PER_MINUTE = 3

          # spec: {role => {spawn: -> { ::Ractor }, restart_history: [Float, ...]}}
          def initialize
            @monitored = {} # ractor -> {role:, spawn: proc, history: [float, ...]}
            @thread = nil
            @stop = false
            @on_respawn = nil # callback(role, new_ractor)
            @disabled = false
          end

          def monitor(role, ractor, spawn_proc)
            @monitored[ractor] = {role: role, spawn: spawn_proc, history: []}
            ractor
          end

          def on_respawn(&block)
            @on_respawn = block
          end

          def start
            @stop = false
            @thread = Thread.new do
              loop do
                break if @stop
                begin
                  ractors = @monitored.keys
                  if ractors.empty?
                    sleep 0.1
                    next
                  end
                  picked, msg = ::Ractor.select(*ractors)
                  info = @monitored.delete(picked)
                  next unless info
                  next if @disabled
                  handle_death(info, msg, exception: false)
                rescue ::Ractor::RemoteError => e
                  picked = e.ractor
                  info = @monitored.delete(picked)
                  next unless info
                  next if @disabled
                  handle_death(info, e.cause, exception: true)
                rescue => e
                  warn "[supervisor] loop error: #{e.class}: #{e.message}"
                end
              end
            end
            self
          end

          def disable!
            @disabled = true
          end

          def stop
            @stop = true
            begin
              @thread&.kill
            rescue
              nil
            end
            begin
              @thread&.join(1)
            rescue
              nil
            end
          end

          private

          def handle_death(info, msg, exception:)
            role = info[:role]
            now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            info[:history] = info[:history].select { |t| now - t < 60 }
            info[:history] << now
            if info[:history].length > MAX_RESTARTS_PER_MINUTE
              raise "too many restarts of #{role} (#{info[:history].length} in 60s)"
            end
            new_r = info[:spawn].call
            new_info = {role: role, spawn: info[:spawn], history: info[:history]}
            @monitored[new_r] = new_info
            @on_respawn&.call(role, new_r, msg, exception)
          end
        end
      end
    end
  end
end
