# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Engine-agnostic DNSSEC 2nd-pass orchestration (design doc ADR-033). After
      # normal resolution returns a response, each engine's driver calls
      # DnssecValidation.validate with two callables:
      #
      #   resolve_message.(qname, qtype_int) -> Wire::Message
      #     a DO=1 recursive resolution (cache + iterative) with NO nested DNSSEC
      #     — used to satisfy the Chain's [:fetch_rrset] effects (DS / DNSKEY).
      #   verify.(canonical_bytes, rrsig, dnskey_set) -> [:secure] | [:bogus, sym]
      #     the crypto check — Pure::DNSSEC.validate_rrset synchronously
      #     (Fiber/Sync) or via the Validator Pool (Ractor).
      #
      # It drives Pure::DNSSEC::Chain to a dnssec_state and computes the response
      # bits (AD, SERVFAIL fail-closed, EDE) per ADR-040.
      module DnssecValidation
        W = Pure::Wire
        DNS = Pure::DNSSEC

        Result = Data.define(:dnssec_state, :ad, :ede_options, :servfail) do
          def servfail? = servfail
        end

        PASSTHROUGH = Result.new(dnssec_state: :indeterminate, ad: 0, ede_options: [].freeze, servfail: false)

        module_function

        # @return [Result]
        def validate(response:, client_query:, trust_anchors:, now:, limits:, resolve_message:, verify:)
          return PASSTHROUGH if DNS::Response.cd_passthrough?(client_query)

          start = build_chain(response, client_query, trust_anchors, now, limits)
          dnssec_state, reason =
            if start.is_a?(Symbol)
              [start, nil] # short-circuit (e.g. :insecure unsigned answer)
            else
              drive(start, resolve_message, verify)
            end

          ad = DNS::Response.ad_value(dnssec_state, client_query)
          servfail = DNS::Response.fail_closed?(dnssec_state)
          ede = servfail ? [DNS::EDE.option_for(reason || :dnssec_bogus)].freeze : [].freeze
          Result.new(dnssec_state: dnssec_state, ad: ad, ede_options: ede, servfail: servfail)
        end

        # Apply a validation Result to the resolved response: fail closed with
        # SERVFAIL+EDE on bogus, otherwise set the AD bit (ADR-040). Drivers call
        # this to produce the client-facing message.
        # @return [Wire::Message]
        def apply(response, client_query, result)
          if result.servfail?
            Pure::Iterative.response_skeleton(client_query, rcode: W::RCODE[:servfail], ad: 0, edns_options: result.ede_options)
          else
            response.with(header: response.header.with(ad: result.ad))
          end
        end

        # === aggressive NSEC (RFC 8198) helpers ===========================

        # Build a synthesised negative response (validated-secure ranges -> AD).
        # @param kind [:nxdomain, :nodata]
        # @param soa [Wire::RR::SOA, nil]
        # @return [Wire::Message]
        def synthesize_negative(client_query, kind, soa)
          rcode = (kind == :nxdomain) ? W::RCODE[:nxdomain] : W::RCODE[:noerror]
          authority = soa ? [soa] : []
          ad = DNS::Response.ad_value(:secure, client_query)
          Pure::Iterative.response_skeleton(client_query, rcode: rcode, authority: authority, ad: ad)
        end

        # Insert a securely-validated negative answer's NSEC/NSEC3 + SOA into the
        # aggressive cache so future in-range queries are answered locally
        # (RFC 8198). TTL is capped per §5.4 / Limits.
        def aggressive_insert(cache, response, now, limits)
          denial = denial_rrsets(response)
          return if denial.empty?
          signer = denial.first.rrsigs.first&.signer_name
          return if signer.nil?
          nsec = denial.select { |s| s.type == W::TYPE[:NSEC] }.flat_map(&:rrs)
          nsec3 = denial.select { |s| s.type == W::TYPE[:NSEC3] }.flat_map(&:rrs)
          soa = response.authority.find { |rr| rr.is_a?(W::RR::SOA) }
          ttl = aggressive_ttl(nsec + nsec3, soa, limits)
          cache.insert(zone: signer.downcase, expires_at: now + ttl, nsec: nsec, nsec3: nsec3, soa: soa)
        end

        def aggressive_ttl(records, soa, limits)
          ttls = records.map(&:ttl)
          ttls << soa.minimum << soa.ttl if soa
          ttls << limits.negative_max_ttl << Pure::DNSSEC::AggressiveCache::MAX_TTL
          ttls.compact.min
        end

        # Run the Chain to a terminal dnssec_state. Returns [state_sym, reason].
        def drive(state, resolve_message, verify, max_steps: 512)
          max_steps.times do
            action = DNS::Chain.next_action(state)
            case action[0]
            when :fetch_rrset
              _, name, type_sym = action
              msg = resolve_message.call(name, W::TYPE[type_sym])
              state = DNS::Chain.apply_fetch(state, message_to_fetch(msg, name, W::TYPE[type_sym]))
            when :verify
              _, _label, canonical, rrsig, dnskey_set = action
              state = DNS::Chain.apply_verify(state, verify.call(canonical, rrsig, dnskey_set))
            when :done
              return [action[1], action[2]]
            end
          end
          [:bogus, :chain_did_not_terminate]
        end

        # Decide the starting Chain state (or a short-circuit Symbol) from the
        # resolved client response.
        def build_chain(response, client_query, trust_anchors, now, limits)
          q = client_query.questions.first
          qname = q.qname.downcase
          qtype = q.qtype
          query = {qname: qname, qtype: qtype, qclass: q.qclass}

          if negative?(response, qtype)
            denial = denial_rrsets(response)
            return :insecure if denial.empty? || denial.all? { |s| s.rrsigs.empty? }
            DNS::Chain.start(query: query, kind: :negative, denial: denial, trust_anchors: trust_anchors, now: now, limits: limits)
          else
            rrset = answer_rrset(response, qname, qtype)
            return :insecure if rrset.nil? || rrset.rrsigs.empty?
            DNS::Chain.start(query: query, kind: :positive, answer: rrset, trust_anchors: trust_anchors, now: now, limits: limits)
          end
        end

        # Convert a fetch sub-resolution response into a Chain::Fetch (DS/DNSKEY
        # RRset, or the NSEC/NSEC3 denial that authenticates an absent DS).
        def message_to_fetch(message, name, type_int)
          return DNS::Chain::Fetch.new(rrset: nil, denial: nil) if message.nil?
          rrset = answer_rrset(message, name, type_int)
          return DNS::Chain::Fetch.new(rrset: rrset, denial: nil) if rrset && !rrset.rrs.empty?
          denial = denial_rrsets(message)
          DNS::Chain::Fetch.new(rrset: nil, denial: denial.empty? ? nil : denial)
        end

        # === extraction helpers ===========================================

        # An answer is "negative" when NXDOMAIN, or NOERROR with no RR of qtype
        # (NODATA). CNAME-only answers for a non-CNAME qtype count as positive
        # (the CNAME RRset is what gets validated).
        def negative?(response, qtype)
          return true if response.header.rcode == W::RCODE[:nxdomain]
          return false unless response.header.rcode == W::RCODE[:noerror]
          answers = response.answers.reject { |rr| rr.is_a?(W::DnssecRR::RRSIG) }
          answers.none? { |rr| rr_type(rr) == qtype || rr_type(rr) == W::TYPE[:CNAME] }
        end

        # The RRset answering (owner, type): the type's RRs, else a CNAME at owner.
        def answer_rrset(message, owner, type_int)
          owner_lc = owner.downcase
          rrs = message.answers.select { |rr| rr_type(rr) == type_int && rr.name.downcase == owner_lc }
          covered = type_int
          if rrs.empty?
            rrs = message.answers.select { |rr| rr_type(rr) == W::TYPE[:CNAME] && rr.name.downcase == owner_lc }
            covered = W::TYPE[:CNAME]
          end
          return nil if rrs.empty?
          DNS::Chain::RRSet.new(owner: owner_lc, type: covered, rrs: rrs.freeze,
            rrsigs: rrsigs_for(message.answers, owner_lc, covered))
        end

        # Group NSEC/NSEC3 (+ their RRSIGs) from the authority section into RRsets.
        def denial_rrsets(message)
          sets = []
          [W::TYPE[:NSEC], W::TYPE[:NSEC3]].each do |t|
            message.authority.select { |rr| rr_type(rr) == t }.group_by { |rr| rr.name.downcase }.each do |owner, rrs|
              sets << DNS::Chain::RRSet.new(owner: owner, type: t, rrs: rrs.freeze,
                rrsigs: rrsigs_for(message.authority, owner, t))
            end
          end
          sets
        end

        def rrsigs_for(rrs, owner_lc, type_covered)
          rrs.select do |rr|
            rr.is_a?(W::DnssecRR::RRSIG) && rr.type_covered == type_covered && rr.name.downcase == owner_lc
          end.freeze
        end

        def rr_type(rr)
          case rr
          when W::RR::A then W::TYPE[:A]
          when W::RR::AAAA then W::TYPE[:AAAA]
          when W::RR::NS then W::TYPE[:NS]
          when W::RR::CNAME then W::TYPE[:CNAME]
          when W::RR::SOA then W::TYPE[:SOA]
          when W::RR::PTR then W::TYPE[:PTR]
          when W::RR::MX then W::TYPE[:MX]
          when W::RR::TXT then W::TYPE[:TXT]
          when W::RR::SRV then W::TYPE[:SRV]
          when W::DnssecRR::DNSKEY then W::TYPE[:DNSKEY]
          when W::DnssecRR::RRSIG then W::TYPE[:RRSIG]
          when W::DnssecRR::NSEC then W::TYPE[:NSEC]
          when W::DnssecRR::NSEC3 then W::TYPE[:NSEC3]
          when W::DnssecRR::DS then W::TYPE[:DS]
          when W::RR::Unknown then rr.type
          end
        end
      end
    end
  end
end
