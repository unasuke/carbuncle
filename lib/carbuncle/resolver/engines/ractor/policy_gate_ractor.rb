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
          # @param reload_sources [Array<Hash>, nil] Pure::Policy.load sources to
          #   replay on :reload / :periodic_tick (ADR-032). nil keeps the
          #   pre-Phase-3 behavior (re-broadcast the current snapshot, no reload).
          # @param reload_allowlist [Hash, nil]
          # @param reload_block_mode [Symbol, nil]
          # @param max_file_bytes [Integer, nil] limits.policy_max_file_bytes (F-4)
          def self.spawn(initial_snapshot:, refresh_interval: 86400, reload_sources: nil, reload_allowlist: nil, reload_block_mode: nil, max_file_bytes: nil)
            reload_sources = ::Ractor.make_shareable(reload_sources) if reload_sources
            reload_allowlist = ::Ractor.make_shareable(reload_allowlist) if reload_allowlist
            ::Ractor.new(initial_snapshot, refresh_interval, reload_sources, reload_allowlist, reload_block_mode, max_file_bytes, name: "policy_gate") do |snap, interval, rsources, rallowlist, rblock_mode, max_bytes|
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
                  # Phase 3 (ADR-032): re-read the local blocklist/allowlist
                  # files and rebuild the snapshot. When no reload sources were
                  # configured, fall back to the pre-Phase-3 behavior of simply
                  # re-broadcasting the current snapshot.
                  if rsources
                    current = Carbuncle::Resolver::Shared::PolicyRefresh.reload(
                      sources: rsources, allowlist: rallowlist, block_mode: rblock_mode, prior: current,
                      max_file_bytes: max_bytes
                    )
                  end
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
