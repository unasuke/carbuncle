# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Iterative
        NSCandidate = Data.define(:name, :addr, :ttl, :zone_cut)

        module Delegation
          module_function

          # Is `name` inside the bailiwick of `zone`?
          # Both names are expected to be fully-qualified (trailing dot).
          # Root (`.`) is bailiwick of every name.
          def bailiwick?(zone:, name:)
            return false if zone.nil? || name.nil?
            zone = zone.downcase
            name = name.downcase
            return true if zone == "."
            zone = "#{zone}." unless zone.end_with?(".")
            name = "#{name}." unless name.end_with?(".")
            return true if name == zone
            name.end_with?(".#{zone}")
          end

          # Given Authority NS records + Additional glue, build NSCandidate list.
          #
          # Glue (Additional A/AAAA) is trusted only if the glue owner name is
          # in-bailiwick of `glue_zone` — the zone the responding server is
          # authoritative for (i.e. the PARENT zone the referral came from),
          # per RFC 8499's "in-bailiwick" definition. This is what lets the root
          # referral's `*.gtld-servers.net` glue (in-bailiwick of `.`) be used to
          # reach `com.`'s servers. `glue_zone` defaults to `zone_cut` for
          # callers that don't distinguish parent/child.
          #
          # NS whose glue is absent or out-of-bailiwick gets addr=nil and must be
          # resolved via sidequery (see state machine).
          #
          # `zone_cut` is the delegated CHILD zone, stored on each candidate.
          def candidates_from_referral(zone_cut:, authority_ns:, additional:, glue_zone: nil)
            glue_zone ||= zone_cut
            ns_names = authority_ns.map { |rr| rr.nsdname.downcase }.uniq
            glue = {}
            additional.each do |rr|
              case rr
              when Wire::RR::A, Wire::RR::AAAA
                key = rr.name.downcase
                next unless ns_names.include?(key)
                next unless bailiwick?(zone: glue_zone, name: key)
                (glue[key] ||= []) << rr.addr
              end
            end

            ttl_by_name = {}
            authority_ns.each do |rr|
              ttl_by_name[rr.nsdname.downcase] = rr.ttl
            end

            candidates = []
            ns_names.each do |name|
              ttl = ttl_by_name[name] || 0
              if glue[name] && !glue[name].empty?
                glue[name].each do |addr|
                  candidates << NSCandidate.new(
                    name: name, addr: addr, ttl: ttl, zone_cut: zone_cut
                  )
                end
              else
                candidates << NSCandidate.new(
                  name: name, addr: nil, ttl: ttl, zone_cut: zone_cut
                )
              end
            end
            candidates
          end
        end
      end
    end
  end
end
