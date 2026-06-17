# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 4 Validator Pool: time-isolated DNSSEC signature verification
        # (design doc §9.3.6). Each Ractor runs the CPU-bound, socket-free
        # Pure::DNSSEC.validate_rrset so a KeyTrap-style runaway is confined to
        # one worker that the Supervisor can kill; the Iterator/Listener never
        # block on crypto.
        #
        # Protocol:
        #   [:validate_rrset, canonical_bytes, rrsig, dnskey_set, requester]
        #     → requester gets [:secure] | [:bogus, reason]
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
                  when :validate_rrset
                    _, canonical, rrsig, dnskey_set, requester = msg
                    result =
                      begin
                        Carbuncle::Resolver::Pure::DNSSEC.validate_rrset(canonical, rrsig, dnskey_set, Process.clock_gettime(Process::CLOCK_REALTIME).to_i)
                      rescue => e
                        [:bogus, :"validator_error_#{e.class.name.split("::").last.downcase}"]
                      end
                    requester << result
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

              # The underlying validator Ractors (shareable), so the Engine can
              # hand them to each Iterator for in-Ractor round-robin dispatch.
              def ractors
                @pool.dup.freeze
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
