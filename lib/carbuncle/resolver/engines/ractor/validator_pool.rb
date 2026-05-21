# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.21 / Q26 — Validator Pool **skeleton**. Phase 0/1
        # `Pure::Iterative` never emits :need_dnssec, so this never receives
        # real work; the Ractors exist so the Engine wire-up is one continuous
        # change in Phase 4.
        #
        # Protocol:
        #   [:validate, rrset, rrsig, dnskey_chain, requester]
        #     → requester gets [:indeterminate]   (Phase 4: real validation)
        #   :stop
        module ValidatorPool
          def self.spawn(count: nil)
            n = count || Etc.nprocessors
            ractors = n.times.map do |i|
              ::Ractor.new(name: "validator-#{i}") do
                loop do
                  msg = ::Ractor.receive
                  break if msg == :stop
                  next unless msg.is_a?(Array)
                  case msg.first
                  when :validate
                    requester = msg[4]
                    requester << [:indeterminate]
                  end
                end
              end
            end
            new(ractors)
          end

          def self.new(ractors)
            obj = Object.new
            obj.instance_variable_set(:@pool, ractors)
            obj.instance_variable_set(:@rr, 0)
            class << obj
              def pick
                r = @pool[@rr % @pool.size]
                @rr += 1
                r
              end

              def stop
                @pool.each do |r|
                  r << :stop
                rescue ::Ractor::ClosedError
                  next
                end
              end

              def size
                @pool.size
              end
            end
            obj
          end
        end
      end
    end
  end
end

require "etc"
