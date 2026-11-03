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

        # `reason` (the Chain's bogus reason, for the bad cache) is optional.
        Result = Data.define(:dnssec_state, :ad, :ede_options, :servfail, :reason) do
          def initialize(dnssec_state:, ad:, ede_options:, servfail:, reason: nil)
            super
          end

          def servfail? = servfail
        end

        PASSTHROUGH = Result.new(dnssec_state: :indeterminate, ad: 0, ede_options: [].freeze, servfail: false, reason: nil)

        module_function

        # @return [Result]
        def validate(response:, client_query:, trust_anchors:, now:, limits:, resolve_message:, verify:)
          return PASSTHROUGH if DNS::Response.cd_passthrough?(client_query)

          dnssec_state, reason = evaluate(response, client_query, trust_anchors, now, limits, resolve_message, verify)

          ad = DNS::Response.ad_value(dnssec_state, client_query)
          # R-44: out of time before validation finished. Not proven bogus, so
          # no EDE and no bad cache, but nothing unvalidated goes out either.
          timed_out = dnssec_state == :indeterminate && reason == :timeout
          servfail = timed_out || DNS::Response.fail_closed?(dnssec_state)
          ede = (servfail && !timed_out) ? [DNS::EDE.option_for(reason || :dnssec_bogus)].freeze : [].freeze
          Result.new(dnssec_state: dnssec_state, ad: ad, ede_options: ede, servfail: servfail, reason: reason)
        end

        # Worst first: the response is only as trustworthy as its weakest RRset.
        STATE_RANK = {bogus: 3, indeterminate: 2, insecure: 1, secure: 0}.freeze

        # Phase 6 spec B-3 (R-04) / ADR-068: validate every RRset the client
        # will rely on — each CNAME hop from the question, then the final
        # RRset (or the denial for the chain's last name) — each with its own
        # Chain. The resolution-wide dnssec_max_sig_verify budget is shared
        # across them (KeyTrap). The combined state is the worst one.
        #
        # The hops' Chains repeat each other's work: every name under the same
        # zones walks the same root DNSKEY, DS and DNSKEY, and every unsigned
        # hop proves the same DS absence again (ADR-067). `memo` keeps each
        # verification's result for the rest of this resolution, so the
        # budget counts distinct verifications, not hops. Without it a chain
        # of 7 CNAMEs through unsigned zones (lightsail.aws.amazon.com) spent
        # 5 per hop and went bogus on the budget.
        # @return [Array(Symbol, Symbol?)] [dnssec_state, reason]
        def evaluate(response, client_query, trust_anchors, now, limits, resolve_message, verify)
          q = client_query.questions.first
          qtype = q.qtype
          name = q.qname.downcase
          budget = limits.dnssec_max_sig_verify
          memo = {}
          outcomes = []

          unless qtype == W::TYPE[:CNAME]
            seen = {}
            while (cname = cname_rrset(response, name)) && !seen[name] && seen.size < limits.max_cname_chain
              seen[name] = true
              state, reason, used = chain_outcome({qname: name, qtype: W::TYPE[:CNAME], qclass: q.qclass},
                :positive, cname, [], trust_anchors, now, limits, budget, resolve_message, verify, memo: memo)
              outcomes << [state, reason]
              budget -= used
              name = cname.rrs.first.target.downcase
              name = "#{name}." unless name.end_with?(".")
            end
          end

          query = {qname: name, qtype: qtype, qclass: q.qclass}
          denial = denial_rrsets(response)
          final = exact_rrset(response, name, qtype)
          state, reason, =
            if final
              chain_outcome(query, :positive, final, denial, trust_anchors, now, limits, budget, resolve_message, verify, memo: memo)
            else
              chain_outcome(query, :negative, nil, denial, trust_anchors, now, limits, budget, resolve_message, verify, memo: memo)
            end
          outcomes << [state, reason]
          outcomes.max_by { |s, _| STATE_RANK.fetch(s, 3) }
        end

        # One Chain run within the remaining verify budget.
        # @return [Array(Symbol, Symbol?, Integer)] [state, reason, verifies used]
        # @param memo [Hash, nil] verification results already in hand (see #evaluate)
        def chain_outcome(query, kind, answer, denial, trust_anchors, now, limits, budget, resolve_message, verify, memo: nil)
          return [:bogus, :sig_verify_exceeded, 0] if budget <= 0
          limits = limits.with(dnssec_max_sig_verify: budget)
          # RRSIGs by some other zone's key do not count (R-02); with none of
          # our own left the answer is as good as unsigned.
          unsigned =
            if kind == :positive
              DNS::Chain.own_signers(answer).rrsigs.empty?
            else
              denial.empty? || denial.all? { |s| DNS::Chain.own_signers(s).rrsigs.empty? }
            end
          start =
            if unsigned
              # B-4 (R-01): unsigned is only insecure if the parent proves it.
              owner = (kind == :positive) ? answer.owner : query[:qname]
              DNS::Chain.start_unsigned(query: query, owner: owner, trust_anchors: trust_anchors, now: now, limits: limits)
            else
              DNS::Chain.start(query: query, kind: kind, answer: answer, denial: denial,
                trust_anchors: trust_anchors, now: now, limits: limits)
            end
          drive_counted(start, resolve_message, verify, memo: memo)
        end

        # The CNAME RRset owned by `owner`, nil when there is none.
        def cname_rrset(message, owner)
          owner_lc = owner.downcase
          rrs = message.answers.select { |rr| rr_type(rr) == W::TYPE[:CNAME] && rr.name.downcase == owner_lc }
          return nil if rrs.empty?
          DNS::Chain::RRSet.new(owner: owner_lc, type: W::TYPE[:CNAME], rrs: rrs.freeze,
            rrsigs: rrsigs_for(message.answers, owner_lc, W::TYPE[:CNAME]))
        end

        # The (owner, type) RRset itself, without answer_rrset's CNAME fallback.
        def exact_rrset(message, owner, type_int)
          owner_lc = owner.downcase
          rrs = message.answers.select { |rr| rr_type(rr) == type_int && rr.name.downcase == owner_lc }
          return nil if rrs.empty?
          DNS::Chain::RRSet.new(owner: owner_lc, type: type_int, rrs: rrs.freeze,
            rrsigs: rrsigs_for(message.answers, owner_lc, type_int))
        end

        # Phase 6 spec A-1 / ADR-066: can the configured trust anchor still
        # validate the live root DNSKEY RRset? Resolves ". DNSKEY" through the
        # same resolve_message the 2nd pass uses and drives the ordinary Chain
        # over it, so no separate validation logic exists to drift.
        #
        # @return [Array(Symbol, Hash)] one of
        #   [:ok, {anchor_key_tags:, signing_key_tags:}]
        #   [:unhealthy, {reason:, anchor_key_tags:, signing_key_tags:}] —
        #     the RRset arrived but did not validate (stale anchor)
        #   [:unknown, {error:, anchor_key_tags:}] — the RRset could not be
        #     fetched, so the anchor cannot be judged either way
        def check_anchor(resolve_message:, verify:, trust_anchors:, now:, limits:)
          anchor_tags = anchor_key_tags(trust_anchors)
          msg = resolve_message.call(".", W::TYPE[:DNSKEY])
          unless msg.is_a?(W::Message)
            return [:unknown, {error: "no response", anchor_key_tags: anchor_tags}]
          end
          unless msg.header.rcode == W::RCODE[:noerror]
            return [:unknown, {error: "rcode #{msg.header.rcode}", anchor_key_tags: anchor_tags}]
          end
          rrset = answer_rrset(msg, ".", W::TYPE[:DNSKEY])
          if rrset.nil? || rrset.type != W::TYPE[:DNSKEY]
            return [:unknown, {error: "no root DNSKEY RRset", anchor_key_tags: anchor_tags}]
          end

          signing_tags = rrset.rrsigs.map(&:key_tag).uniq.sort
          start = build_chain(msg, anchor_probe_query, trust_anchors, now, limits)
          state, reason = start.is_a?(Symbol) ? [start, :rrsigs_missing] : drive(start, resolve_message, verify)
          details = {anchor_key_tags: anchor_tags, signing_key_tags: signing_tags}
          return [:unknown, details.merge(error: "timeout")] if state == :indeterminate
          (state == :secure) ? [:ok, details] : [:unhealthy, details.merge(reason: reason)]
        end

        # Key tags the configured root anchor carries: DS records name theirs,
        # DNSKEY records get one computed (RFC 4034 App. B).
        def anchor_key_tags(trust_anchors)
          root = trust_anchors.for(".")
          (root[:ds].map(&:key_tag) + root[:dnskeys].map { |k| W::DnssecRR.key_tag(k) }).uniq.sort
        end

        # The client query check_anchor validates against: ". DNSKEY", DO=1.
        def anchor_probe_query
          header = W::Header.new(id: 0, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
            z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 1)
          edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
          W::Message.new(header: header,
            questions: [W::Question.new(qname: ".", qtype: W::TYPE[:DNSKEY], qclass: W::CLASS_IN)].freeze,
            answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns)
        end

        # Phase 6 spec B-5 / ADR-069: the Result for a cache hit whose entry was
        # stored already validated (:secure / :insecure) — no second validation.
        def cached_result(dnssec_state, client_query)
          Result.new(dnssec_state: dnssec_state, ad: DNS::Response.ad_value(dnssec_state, client_query),
            ede_options: [].freeze, servfail: false, reason: nil)
        end

        # Apply a validation Result to the resolved response: fail closed with
        # SERVFAIL+EDE on bogus, otherwise set the AD bit (ADR-040). Drivers call
        # this to produce the client-facing message — last touch before the
        # listener encodes bytes for the client, so this is also where we strip
        # DNSSEC auxiliary records for clients that didn't ask for them
        # (RFC 4035 §3.2.1: DNSSEC RRs only flow back when the query set DO=1).
        # Internal flows that need the records — the cache and the aggressive
        # NSEC cache — both touch `response` before apply runs.
        # @return [Wire::Message]
        def apply(response, client_query, result)
          if result.servfail?
            return Pure::Iterative.response_skeleton(client_query, rcode: W::RCODE[:servfail], ad: 0, edns_options: result.ede_options)
          end
          msg = response.with(header: response.header.with(ad: result.ad))
          return msg if dnssec_visible_to_client?(client_query)
          strip_dnssec_rrs(msg)
        end

        # True when the client opted in to DNSSEC records on the response: the
        # DO bit and only the DO bit (RFC 4035 §3.2.1). AD=1 in a query is NOT
        # such an opt-in — RFC 6840 §5.7 defines it as a signal that the
        # requester understands the AD bit "without also requesting DNSSEC data
        # via the DO bit". AD=1 still influences whether we *set* AD on the
        # reply (§5.8), which is `DNSSEC::Response.ad_bit?`'s job, not this one.
        def dnssec_visible_to_client?(client_query)
          client_query.edns&.do_flag ? true : false
        end

        # Filter `Wire::DnssecRR::*` out of answers / authority / additional and
        # recompute the section counts. `message.edns` is a separate slot (EDNS
        # OPT lives there, not in `additional`) so it's untouched.
        def strip_dnssec_rrs(msg)
          dnssec = ->(rr) { rr.is_a?(W::DnssecRR::DNSKEY) || rr.is_a?(W::DnssecRR::DS) || rr.is_a?(W::DnssecRR::RRSIG) || rr.is_a?(W::DnssecRR::NSEC) || rr.is_a?(W::DnssecRR::NSEC3) }
          answers = msg.answers.reject(&dnssec)
          authority = msg.authority.reject(&dnssec)
          additional = msg.additional.reject(&dnssec)
          header = msg.header.with(
            an_count: answers.length,
            ns_count: authority.length,
            ar_count: additional.length + (msg.edns ? 1 : 0)
          )
          msg.with(header: header, answers: answers.freeze, authority: authority.freeze, additional: additional.freeze)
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
          drive_counted(state, resolve_message, verify, max_steps: max_steps).first(2)
        end

        # drive, plus how many signature verifications the run used.
        # @param memo [Hash, nil] when given, a verification identical to one
        #   already in it is answered from it and not counted (see #evaluate);
        #   new results are added
        # @return [Array(Symbol, Symbol?, Integer)]
        def drive_counted(state, resolve_message, verify, max_steps: 512, memo: nil)
          max_steps.times do
            action = DNS::Chain.next_action(state)
            case action[0]
            when :fetch_rrset
              _, name, type_sym = action
              msg = resolve_message.call(name, W::TYPE[type_sym])
              # The driver ran out of the query's time budget (R-44).
              return [:indeterminate, :timeout, state.verify_count] if msg == :timeout
              state = DNS::Chain.apply_fetch(state, message_to_fetch(msg, name, W::TYPE[type_sym]))
            when :verify
              _, _label, canonical, rrsig, dnskey_set = action
              key = memo && verify_key(canonical, rrsig, dnskey_set)
              if key && memo.key?(key)
                state = DNS::Chain.apply_verify(state, memo[key], counted: false)
              else
                result = verify.call(canonical, rrsig, dnskey_set)
                memo[key] = result if key
                state = DNS::Chain.apply_verify(state, result)
              end
            when :done
              return [action[1], action[2], state.verify_count]
            end
          end
          [:bogus, :chain_did_not_terminate, state.verify_count]
        end

        # What a verification's result depends on, minus the TTLs. Records come
        # back from the cache with their TTLs counting down, and validate_rrset
        # never reads them (the canonical form carries the RRSIG's Original
        # TTL), so they must not tell two identical verifications apart. `now`
        # is fixed for the whole resolution.
        def verify_key(canonical, rrsig, dnskey_set)
          [canonical, rrsig.with(ttl: 0), (dnskey_set || []).map { |k| k.with(ttl: 0) }]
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
            # The authority's NSEC/NSEC3 travel along: a wildcard-expanded answer
            # needs them to prove no closer name exists (R-05).
            DNS::Chain.start(query: query, kind: :positive, answer: rrset, denial: denial_rrsets(response),
              trust_anchors: trust_anchors, now: now, limits: limits)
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

        # Delegates to the single source of truth in Wire (pure/wire/rr_type.rb).
        # Until ADR-043 this was a private copy that diverged from
        # Pure::Iterative.rr_type — the latter omitted DnssecRR cases and broke
        # DNSSEC resolution end-to-end while the chain-side copy here was correct.
        def rr_type(rr)
          W.rr_type(rr)
        end
      end
    end
  end
end
