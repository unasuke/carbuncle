# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.6 / §6.13 / Q37 / Q38.
        #
        # Holds the current `Pure::Policy::Snapshot` and broadcasts a new
        # snapshot to Iterator Ractors when reload happens. Phase 1 takes the
        # design doc §7.3 case B (Snapshot 配布) since spike P1-S1 has not yet
        # run; switching to case A (Gate-mediated match) requires only a
        # message protocol change and is left as a future ADR (§10 ADR-019
        # neighbourhood).
        #
        # Ractor.receive(timeout:) is unsupported in Ruby 4.0.4 (P1-S2), so
        # the periodic-fetch tick is implemented with an internal Thread that
        # sleeps and posts `[:periodic_tick]` back into the Ractor mailbox.
        #
        # Protocol:
        #   [:get, requester]          → current Snapshot
        #   [:reload, reason]          → trigger immediate fetch + broadcast
        #   [:set_iterators, [...]]    → register Iterator Ractors
        #   [:periodic_tick]           → (internal) trigger periodic fetch
        #   :stop                      → exit
        module PolicyGateRactor
          # @param initial_snapshot [Pure::Policy::Snapshot]
          # @param refresh_interval [Integer] seconds (Phase 1 default 86400)
          # @param fetch_strategy [Proc, nil] called when reload happens — receives
          #   the current snapshot and returns a new one (or the same one if
          #   no change). The Ractor can't capture closures across boundaries,
          #   so for Phase 1 we accept a Symbol-keyed Hash that the Ractor
          #   interprets internally (see Engine wiring). Phase 1 keeps this
          #   minimal: no periodic fetch when fetch_strategy is nil.
          # @return [::Ractor]
          def self.spawn(initial_snapshot:, refresh_interval: 86400)
            ::Ractor.new(initial_snapshot, refresh_interval, name: "policy_gate") do |snap, interval|
              current = snap
              iterators = []
              ticker_thread = nil

              start_ticker = lambda do
                next if interval <= 0
                self_ractor = ::Ractor.current
                ticker_thread = Thread.new(self_ractor, interval) do |target, secs|
                  loop do
                    sleep(secs)
                    begin
                      target << [:periodic_tick]
                    rescue ::Ractor::ClosedError
                      break
                    end
                  end
                end
              end

              start_ticker.call

              loop do
                msg = ::Ractor.receive
                break if msg == :stop
                next unless msg.is_a?(Array)

                case msg.first
                when :set_iterators
                  iterators = (msg[1] || []).dup.freeze
                  iterators.each { |r| r << [:snapshot, current] }
                when :get
                  requester = msg[1]
                  requester << current
                when :reload, :periodic_tick
                  # Phase 1 minimum: emit reload event; actual HTTP-fetch wiring
                  # is done by Engine handing a fetched Snapshot via `:set_snapshot`.
                  iterators.each { |r| r << [:snapshot, current] }
                when :set_snapshot
                  current = msg[1]
                  iterators.each { |r| r << [:snapshot, current] }
                end
              end

              begin
                ticker_thread&.kill
              rescue
                nil
              end
            end
          end
        end
      end
    end
  end
end
