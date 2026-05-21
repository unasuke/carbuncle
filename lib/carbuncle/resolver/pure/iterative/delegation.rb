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
          # Only glue inside the bailiwick of `zone_cut` is trusted as an addr;
          # bailiwick-external NS gets addr=nil and must be resolved via sidequery.
          def candidates_from_referral(zone_cut:, authority_ns:, additional:)
            ns_names = authority_ns.map { |rr| rr.nsdname.downcase }.uniq
            glue = {}
            additional.each do |rr|
              case rr
              when Wire::RR::A, Wire::RR::AAAA
                key = rr.name.downcase
                next unless ns_names.include?(key)
                next unless bailiwick?(zone: zone_cut, name: key)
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
