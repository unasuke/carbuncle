# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      # RFC 6303 locally served zones (ADR-060). Reverse zones for address space
      # that has no global meaning are answered here as empty zones instead of
      # being resolved, so private PTR lookups never leak to the AS112 servers.
      #
      # A zone set is a frozen Hash of zone name => true, so it is
      # Ractor-shareable and can be handed to Iterator Ractors at spawn.
      module LocalZones
        # RFC 6303 §4.1 – §4.6, in the order the RFC lists them.
        ZONES = Ractor.make_shareable([
          # §4.1 RFC 1918
          "10.in-addr.arpa.",
          *(16..31).map { |n| "#{n}.172.in-addr.arpa." },
          "168.192.in-addr.arpa.",
          # §4.2 RFC 5735 / RFC 5737
          "0.in-addr.arpa.",
          "127.in-addr.arpa.",
          "254.169.in-addr.arpa.",
          "2.0.192.in-addr.arpa.",
          "100.51.198.in-addr.arpa.",
          "113.0.203.in-addr.arpa.",
          "255.255.255.255.in-addr.arpa.",
          # §4.3 :: and ::1
          "#{(["0"] * 32).join(".")}.ip6.arpa.",
          "1.#{(["0"] * 31).join(".")}.ip6.arpa.",
          # §4.4 ULA
          "d.f.ip6.arpa.",
          # §4.5 link-local
          "8.e.f.ip6.arpa.",
          "9.e.f.ip6.arpa.",
          "a.e.f.ip6.arpa.",
          "b.e.f.ip6.arpa.",
          # §4.6 documentation prefix
          "8.b.d.0.1.0.0.2.ip6.arpa."
        ])

        # RFC 6303 §3: the SOA TTL and negative TTL should match; 3 hours is
        # the RFC's own example.
        TTL = 10800
        RNAME = "nobody.invalid."

        # @param enabled [Boolean] false disables every zone (RFC 6303 §3 MUST)
        # @param disabled [Array<String>] zones to leave to normal resolution;
        #   each must be one of ZONES (callers validate and normalize)
        # @return [Hash{String=>true}] frozen, Ractor-shareable
        def self.build(enabled: true, disabled: [])
          return Ractor.make_shareable({}) unless enabled
          Ractor.make_shareable((ZONES - disabled).to_h { |z| [z, true] })
        end

        DEFAULT = build

        # Normalize a zone name to the form ZONES uses (lowercase, trailing dot).
        def self.normalize(name)
          n = name.to_s.downcase
          n.end_with?(".") ? n : "#{n}."
        end

        # @param zones [Hash{String=>true}]
        # @param qname [String]
        # @return [String, nil] the locally served zone containing qname
        def self.match(zones, qname)
          return nil if zones.empty?
          labels = normalize(qname).chomp(".").split(".")
          labels.each_index do |i|
            candidate = "#{labels[i..].join(".")}."
            return candidate if zones[candidate]
          end
          nil
        end

        # The empty-zone answer when `query` falls inside a locally served zone,
        # or nil when it should be resolved normally. Class IN only: the zones
        # are IN reverse zones, and a CH/HS query is not ours to answer.
        #
        # RFC 6303 §3: AA=1 NXDOMAIN below the apex; SOA / NS / NODATA at the
        # apex. The SOA rides in the authority section of every negative answer
        # so clients can negative-cache it (RFC 2308).
        # @param zones [Hash{String=>true}]
        # @param query [Wire::Message]
        # @return [Wire::Message, nil]
        def self.answer(zones, query)
          q = query.questions.first
          return nil if q.nil? || q.qclass != Wire::CLASS_IN
          zone = match(zones, q.qname)
          return nil if zone.nil?

          soa = Wire::RR::SOA.new(name: zone, ttl: TTL, mname: zone, rname: RNAME,
            serial: 1, refresh: 3600, retry: 1200, expire: 604800, minimum: TTL)
          if normalize(q.qname) != zone
            return Iterative.response_skeleton(query, rcode: Wire::RCODE[:nxdomain], authority: [soa], aa: 1)
          end

          ns = Wire::RR::NS.new(name: zone, ttl: TTL, nsdname: zone)
          answers = case q.qtype
          when Wire::TYPE[:SOA] then [soa]
          when Wire::TYPE[:NS] then [ns]
          when Wire::TYPE[:ANY] then [soa, ns]
          else []
          end
          authority = answers.empty? ? [soa] : []
          Iterative.response_skeleton(query, rcode: Wire::RCODE[:noerror], answers: answers, authority: authority, aa: 1)
        end
      end
    end
  end
end
