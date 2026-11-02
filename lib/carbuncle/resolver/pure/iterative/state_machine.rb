# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Iterative
        # State carries the spec-listed conceptual fields plus three implementation
        # bookkeeping fields (phase / pending / final). The bookkeeping fields are an
        # internal mechanism for tracking the deterministic effect sequence between
        # `next_action` invocations and are not part of the public contract.
        State = Data.define(
          :client_query,
          :qname,
          :qtype,
          :qclass,
          :current_ns_candidates,
          :tried_ns,
          :root_hints,
          :qname_minimization,
          :cname_chain,
          :cname_answer_rrs,
          :minimization_progress,
          :pending_validation,
          :expected_case,
          :depth,
          :sidequery_budget,
          :now,
          :limits,
          # implementation bookkeeping (not in the conceptual spec State)
          :phase,        # :need_cache, :need_clock, :need_random, :need_query, :done, :failed
          :pending,      # Hash for transitional payload (e.g., {addr:, packet:})
          :final,        # for phase==:done: response Message; for :failed: rcode symbol
          :last_sent_tx, # last TXID we sent upstream (for response correlation)
          :inflight_addr, # address of currently-inflight upstream query
          # sidequery (glueless / out-of-bailiwick NS address resolution)
          :parent,           # suspended parent State when this is a sub-resolution; nil at top level
          :oob_targets_used, # count of NS names sidequeried this resolution (vs max_out_of_bailiwick_target)
          :sidequery,        # {ns_name:, family:} when this State is a sub-resolution; nil otherwise
          # delegation cache
          :pending_cache_puts,           # Array of {key:, rrs:} RRsets (NS delegations / NS addresses) awaiting :cache_put
          :started_from_delegation_cache, # true if this qname's resolution began at a cached (non-root) delegation
          # Phase 4: when true, outgoing upstream queries carry DO=1 so the
          # authoritative servers return RRSIG/NSEC/DNSKEY for the Chain to verify
          # (design doc / ADR-040). Default false keeps the non-DNSSEC path intact.
          :dnssec,
          # Phase 6 spec D-2 (R-17 c): a negative answer this zone's servers gave
          # without an SOA that confirms it, as {kind:, authority:}. Returned
          # (uncached) only if no server of the zone does better; nil otherwise.
          :unconfirmed_negative
        )

        ROOT = "."

        # Response codes whose sections are used (Phase 6 spec D-1).
        ACCEPTED_RCODES = [Wire::RCODE[:noerror], Wire::RCODE[:nxdomain]].freeze

        # Build initial State from a client query Message.
        # @param query [Wire::Message]
        # @param limits [Shared::Limits]
        # @param root_hints [Array<NSCandidate>]
        # @param qname_minimization [Boolean] true to enable RFC 9156 QNAME
        #   minimization (Phase 1 RactorEngine default). false (the historical
        #   default) keeps the State at "final stage" so the outgoing query is
        #   always the full qname — compatible with Phase 0 SyncDriver and tests.
        # @return [State]
        def self.initial(query:, limits:, root_hints:, qname_minimization: false, dnssec: false)
          q = query.questions.first
          raise ArgumentError, "no question" if q.nil?
          qname_lc = q.qname.downcase
          State.new(
            client_query: query,
            qname: qname_lc,
            qtype: q.qtype,
            qclass: q.qclass,
            current_ns_candidates: root_hints.dup.freeze,
            tried_ns: [].freeze,
            root_hints: root_hints.dup.freeze,
            qname_minimization: qname_minimization,
            cname_chain: [].freeze,
            cname_answer_rrs: [].freeze,
            minimization_progress: initial_minimization_progress(qname_lc, qname_minimization),
            pending_validation: nil,
            expected_case: nil,
            depth: 0,
            sidequery_budget: limits.sidequery_budget,
            now: nil,
            limits: limits,
            phase: :need_cache,
            pending: nil,
            final: nil,
            last_sent_tx: nil,
            inflight_addr: nil,
            parent: nil,
            oob_targets_used: 0,
            sidequery: nil,
            pending_cache_puts: [].freeze,
            started_from_delegation_cache: false,
            dnssec: dnssec,
            unconfirmed_negative: nil
          )
        end

        # Initial QNAME-minimization progress for a (re)started resolution of
        # `qname`. With minimization on, start at 0 (query the rightmost label
        # first); with it off, jump straight to the final stage. Shared by
        # `initial` and `follow_cname` (which restarts the target from root).
        def self.initial_minimization_progress(qname, qname_minimization)
          qname_minimization ? 0 : (qname.chomp(".").split(".").length - 1)
        end
        private_class_method :initial_minimization_progress

        # Derive the (qname, qtype) the resolver should send for the current
        # minimization step. Intermediate stages truncate the qname to the
        # rightmost (progress + 1) labels and use NS qtype; the final stage
        # uses the full qname and the client-supplied qtype.
        # @return [Array(String, Integer)]
        def self.outgoing_question(state)
          full_labels = state.qname.chomp(".").split(".")
          progress = state.minimization_progress
          if progress >= full_labels.length - 1
            [state.qname, state.qtype]
          else
            labels = full_labels.last(progress + 1)
            ["#{labels.join(".")}.", Wire::TYPE[:NS]]
          end
        end

        def self.intermediate_stage?(state)
          full_labels = state.qname.chomp(".").split(".")
          state.minimization_progress < full_labels.length - 1
        end

        # Decide the next effect descriptor based on the current State.
        # @param state [State]
        # @return [Array]
        def self.next_action(state)
          # Drain queued delegation/NS-address cache writes before anything else
          # (including terminal phases) so they are never dropped on completion.
          unless state.pending_cache_puts.empty?
            put = state.pending_cache_puts.first
            return [:cache_put, put[:key], put[:rrs]]
          end
          case state.phase
          when :need_cache
            # The 3rd element flags an "internal" lookup: every :cache_lookup
            # EXCEPT the initial client-query lookup. The Ractor driver registers a
            # coalescing in-flight entry only for that initial :get (and drains it
            # at :done/:iterate_failed); every other lookup — CNAME targets and
            # sidequery sub-resolutions — must use read-only :peek instead, or its
            # in-flight entry leaks forever and eventually wedges an iterator on a
            # later :wait (daemon-only; SyncDriver has no coalescing). Internal
            # lookups are also kept out of the client cache_hits/misses counters.
            internal = !(state.parent.nil? && state.cname_chain.empty?)
            # 4th element: may this lookup use glue (ADR-070)? Only a sidequery
            # resolving an NS address may; the client's question and CNAME
            # targets need an answer, not a referral's additional section.
            accept_glue = !state.parent.nil?
            [:cache_lookup, Cache::Key.new(name_lc: state.qname, qtype: state.qtype, qclass: state.qclass), internal, accept_glue]
          when :need_delegation
            # RFC 4035 §2.4 / §5.2: a zone's DS RRset lives in the PARENT zone,
            # not the zone itself. Look up the closest delegation for the parent
            # name so a DS/example. query is sent to the root's NS, not to
            # example.'s NS (which would NODATA the DS and break the chain).
            [:delegation_lookup, delegation_qname(state)]
          when :need_clock
            [:now]
          when :need_random
            [:random_bytes, 18]
          when :need_query
            # The 4th element is the transport: :udp by default, :tcp when a prior
            # UDP response was truncated (TC=1) and we are re-asking the same server
            # over TCP (RFC 7766). Drivers ignore/default it for backwards compat.
            [:query_ns, state.pending.fetch(:addr), state.pending.fetch(:packet), state.pending[:transport] || :udp]
          when :done
            [:done, state.final]
          when :failed
            [:fail, state.final]
          else
            raise "unexpected phase: #{state.phase.inspect}"
          end
        end

        # Pop the delegation/NS-address cache write just handled by :cache_put.
        def self.apply_cache_put_done(state)
          state.with(pending_cache_puts: state.pending_cache_puts.drop(1).freeze)
        end

        # @param state [State]
        # @param entry [Cache::Entry, nil]
        # @param now [Float, nil] monotonic seconds; when given, served TTLs are
        #   aged by the time the entry has spent in cache (now - inserted_at).
        def self.apply_cache_hit(state, entry, now = nil)
          # Inside a sidequery sub-resolution the exact (ns_name, qtype) answer
          # cache is the NS-address cache: a positive hit folds the addresses back
          # into the suspended parent (no client response), a negative hit folds an
          # empty set (→ AAAA fallback / drop), a miss proceeds to the delegation
          # walk like any other name.
          if state.sidequery
            if entry.nil?
              # An in-zone glueless NS is only looked up, never resolved (R-20).
              return resume_parent(state, []) if state.sidequery[:cache_only]
              return state.with(phase: :need_delegation)
            end
            rr_class = (state.qtype == Wire::TYPE[:AAAA]) ? Wire::RR::AAAA : Wire::RR::A
            addrs = entry.negative ? [] : entry.rdata.select { |rr| rr.is_a?(rr_class) }.map(&:addr)
            return resume_parent(state, addrs)
          end

          if entry
            response = build_response_from_cache(state, entry, now)
            state.with(phase: :done, final: response)
          else
            # Answer-cache miss: try to start from the closest cached delegation
            # instead of re-walking from the root hints.
            state.with(phase: :need_delegation)
          end
        end

        # Result of a :delegation_lookup effect (Cache::Delegation or nil). On a
        # hit, install the cached zone's NS candidates and resume QName
        # minimization one label below the zone cut; flag the resolution as
        # cache-started so a later infrastructure failure can re-prime from root.
        # On a miss, fall back to the root hints exactly as before.
        # @param state [State]
        # @param deleg [Cache::Delegation, nil]
        def self.apply_delegation(state, deleg)
          if deleg.nil?
            return state.with(
              current_ns_candidates: state.root_hints.dup.freeze,
              minimization_progress: initial_minimization_progress(state.qname, state.qname_minimization),
              started_from_delegation_cache: false,
              phase: :need_clock
            )
          end
          candidates = candidates_from_delegation(deleg)
          progress = state.qname_minimization ? deleg.zone_cut.chomp(".").split(".").length : initial_minimization_progress(state.qname, false)
          state.with(
            current_ns_candidates: candidates.freeze,
            minimization_progress: progress,
            started_from_delegation_cache: true,
            tried_ns: [].freeze,
            expected_case: nil,
            phase: :need_clock
          )
        end

        # Build NSCandidate[] from a cached Cache::Delegation (zone_cut + NS RRs +
        # cached A/AAAA addresses). NS names with no cached address get addr=nil
        # and are resolved by sidequery, exactly like a fresh referral.
        def self.candidates_from_delegation(deleg)
          deleg.ns_rrs.flat_map do |ns_rr|
            name = ns_rr.nsdname.downcase
            addr_rrs = deleg.addr_rrs_by_name[name] || []
            if addr_rrs.empty?
              [NSCandidate.new(name: name, addr: nil, ttl: ns_rr.ttl, zone_cut: deleg.zone_cut)]
            else
              addr_rrs.map { |a| NSCandidate.new(name: name, addr: a.addr, ttl: ns_rr.ttl, zone_cut: deleg.zone_cut) }
            end
          end
        end
        private_class_method :candidates_from_delegation

        # @param state [State]
        # @param now [Float] monotonic seconds
        def self.apply_clock(state, now)
          state.with(now: now, phase: :need_random)
        end

        # @param state [State]
        # @param bytes [String] 18 bytes: 2 TxID + 2 reserved + rest 0x20 entropy.
        #   Bytes 2..3 were meant for the source port but are unused: drivers leave
        #   the port to the kernel (a fresh unbound socket per query). Kept so the
        #   0x20 entropy offset does not move (ADR-059).
        def self.apply_random_bytes(state, bytes)
          raise ArgumentError, "need >= 4 random bytes" if bytes.bytesize < 4
          tx = bytes.byteslice(0, 2).unpack1("n")
          entropy = bytes.byteslice(4, bytes.bytesize - 4) || +""
          outgoing_qname, outgoing_qtype = outgoing_question(state)
          expected_case = randomize_case(outgoing_qname, entropy)
          next_candidate = pick_candidate(state)
          if next_candidate.nil?
            return settle(state, :fail, :servfail)
          end
          unless next_candidate.addr
            # Glueless / out-of-bailiwick NS: resolve its address via a sidequery
            # (a sub-resolution started from the root hints) before we can query it.
            return start_sidequery(state, next_candidate, bytes)
          end
          packet = build_query_packet(tx, expected_case, outgoing_qtype, state.qclass, dnssec: state.dnssec)
          state.with(
            expected_case: expected_case,
            last_sent_tx: tx,
            inflight_addr: next_candidate.addr,
            pending: {addr: next_candidate.addr, packet: packet}.freeze,
            phase: :need_query
          )
        end

        # @param state [State]
        # @param bytes [String, nil] raw bytes from upstream, or nil if I/O failed
        # @param source [Object] address of the responding NS
        def self.apply_response(state, bytes, source)
          _ = state.limits # accessed in helpers

          if bytes.nil?
            return retry_or_fallback(state, reason: :io_failure)
          end

          begin
            msg = Wire.decode(bytes)
          rescue Wire::DecodeError
            return retry_or_fallback(state, reason: :decode_error)
          end

          if msg.header.id != state.last_sent_tx
            return retry_or_fallback(state, reason: :txid_mismatch)
          end
          q = msg.questions.first
          # Compare raw byte form for 0x20 case-randomization check (codec preserves
          # Question.qname case on decode). The expected qtype comes from
          # outgoing_question — for QMin intermediate stages this is NS, not the
          # client-supplied state.qtype.
          _, outgoing_qtype = outgoing_question(state)
          if q.nil? || q.qname != state.expected_case || q.qtype != outgoing_qtype
            return retry_or_fallback(state, reason: :case_or_question_mismatch)
          end

          # RFC 7766: a truncated (TC=1) UDP answer is incomplete — re-ask the
          # SAME server over TCP (same TXID/case, same packet) before acting on its
          # contents. Critical for DNSSEC, where RRSIG/DNSKEY sets overflow the
          # 1232-byte UDP buffer; without this the chain sees no RRSIG and falls to
          # insecure for everything. Applies to every response (referral / answer /
          # NODATA), not just DNSSEC. Guard against looping when TCP is also TC=1.
          if msg.header.tc == 1 && state.pending && state.pending[:transport] != :tcp
            return state.with(pending: state.pending.merge(transport: :tcp).freeze, phase: :need_query)
          end

          zone_cut = current_zone_cut(state)

          # Phase 6 spec D-1 (R-18): only NOERROR and NXDOMAIN carry an answer.
          # SERVFAIL, REFUSED, FORMERR, NOTIMP, ... say this server could not
          # answer, so whatever is in the sections — an answer, a referral — is
          # not used, and the next server is tried. AA is not required: a server
          # that omits it but answers correctly is still usable.
          # On a minimized query the error may only mean the server mishandles
          # QMin (some answer minimized NS queries with an error yet answer the
          # full name), so stop minimizing and ask the full qname first, as
          # Unbound's relaxed mode does; an error there moves to the next server.
          unless ACCEPTED_RCODES.include?(msg.header.rcode)
            return fallback_to_full_qname(state) if intermediate_stage?(state)
            return retry_or_fallback(state, reason: :bad_rcode)
          end

          # QNAME-minimization intermediate stage: we asked "<suffix>. NS". A zone
          # cut's NS appear either as a referral (NS in AUTHORITY, aa=0) or — when
          # the answering server is authoritative for the child zone too — as an
          # authoritative answer (NS in ANSWER, aa=1; e.g. google.com's servers
          # return l.google.com's NS in the answer section). Recognize both and
          # descend, otherwise the NS RRset is ignored and the resolver retries
          # every server and SERVFAILs. With no NS here, fall through to the
          # normal handling below (empty-non-terminal handling is a follow-up).
          if intermediate_stage?(state)
            ns_records = (msg.answers + msg.authority).select do |rr|
              rr.is_a?(Wire::RR::NS) && Delegation.bailiwick?(zone: zone_cut, name: rr.name)
            end
            return descend_referral(state, ns_records, msg.additional) unless ns_records.empty?
            # No delegation at the minimized name. If it merely exists with no NS
            # (NODATA / empty non-terminal, e.g. ns.cloudflare.com inside
            # cloudflare.com), reveal one more label and re-ask the same servers
            # (RFC 9156 §2.3).
            return advance_minimization(state) if msg.header.rcode != Wire::RCODE[:nxdomain]
            # NXDOMAIN at an interior minimized label is NOT proof the full name is
            # absent: awsdns/Route53 answer NXDOMAIN for an empty non-terminal
            # instead of NODATA (RFC 8020 violation). Disable minimization for the
            # rest of this resolution and re-ask the same servers with the full
            # qname; a genuine NXDOMAIN resurfaces there authoritatively
            # (RFC 9156 §2.4.1). Regression: x.com via {a..d}.{r10,u10}.twtrdns.net,
            # whose interior u10/r10 ENTs return NXDOMAIN from awsdns.
            return fallback_to_full_qname(state)
          end

          rcode = msg.header.rcode

          if rcode == Wire::RCODE[:nxdomain]
            # RFC 2308 §1: when the answer section carries a CNAME chain, the
            # NXDOMAIN rcode applies to the LAST name of the chain, not to qname —
            # so a CNAME here must be followed, not finalized as a negative. The
            # server's claim that the target is absent is not trusted either:
            # follow_cname restarts the target from the root, so a lame/stale
            # opinion about a foreign zone never becomes the answer. (Regression:
            # online.royalbluetea.com — muumuu-domain answers CNAME
            # user.shop-pro.jp + NXDOMAIN from a stale shop-pro.jp zone remnant it
            # still hosts, while the real shop-pro.jp delegation resolves fine.)
            # A qtype=CNAME query is exempt: the chain itself is the answer, so
            # the negative stands as-is.
            cname = msg.answers.find { |rr| rr.is_a?(Wire::RR::CNAME) && rr.name == state.qname }
            if cname && state.qtype != Wire::TYPE[:CNAME]
              return follow_cname(state, cname, msg)
            end
            return finalize_nx(state, msg, zone_cut)
          end

          matching = msg.answers.select do |rr|
            rr_name(rr) == state.qname && rr_type(rr) == state.qtype
          end

          if !matching.empty?
            return finalize_answer(state, msg, matching)
          end

          cname = msg.answers.find { |rr| rr.is_a?(Wire::RR::CNAME) && rr.name == state.qname }
          if cname
            return follow_cname(state, cname, msg)
          end

          authority_ns = msg.authority.select do |rr|
            rr.is_a?(Wire::RR::NS) && Delegation.bailiwick?(zone: zone_cut, name: rr.name)
          end
          if !authority_ns.empty?
            return descend_referral(state, authority_ns, msg.additional)
          end

          if msg.answers.empty? && msg.authority.any? { |rr| rr.is_a?(Wire::RR::SOA) }
            return finalize_nodata(state, msg, zone_cut)
          end

          retry_or_fallback(state, reason: :empty_response)
        end

        # Placeholder for Phase 4 — Phase 0 never emits :need_dnssec.
        def self.apply_dnssec_result(state, _result)
          state
        end

        # Construct a fail response Message from a State + rcode symbol.
        def self.fail_response(state, rcode_symbol)
          rcode = Wire::RCODE.fetch(rcode_symbol)
          build_response(state, rcode: rcode, answers: [], authority: [], additional: [])
        end

        # Build a fail Message from a query alone (no State). Used by RactorEngine's
        # Listener and SyncDriver-style code when rate_limited / fetch_limit_timeout /
        # FORMERR happens before iteration begins, so building a State is overkill.
        # @param query [Wire::Message]
        # @param rcode_symbol [:servfail | :nxdomain | :formerr | :refused]
        # @return [Wire::Message]
        def self.fail_response_for_query(query, rcode_symbol)
          rcode = Wire::RCODE.fetch(rcode_symbol)
          response_skeleton(query, rcode: rcode)
        end

        # Construct a block response Message from a client query + policy decision.
        # @param query [Wire::Message]
        # @param decision [Symbol] :block_nxdomain | :block_null | :block_refused
        def self.block_response(query:, decision:)
          q = query.questions.first
          raise ArgumentError, "no question" if q.nil?
          qname_lc = q.qname.downcase

          case decision
          when :block_nxdomain
            response_skeleton(query, rcode: Wire::RCODE[:nxdomain])
          when :block_refused
            response_skeleton(query, rcode: Wire::RCODE[:refused])
          when :block_null
            answers = case q.qtype
            when Wire::TYPE[:A]
              [Wire::RR::A.new(name: qname_lc, ttl: 60, addr: IPAddr.new("0.0.0.0").freeze)]
            when Wire::TYPE[:AAAA]
              [Wire::RR::AAAA.new(name: qname_lc, ttl: 60, addr: IPAddr.new("::").freeze)]
            else
              []
            end
            response_skeleton(query, rcode: Wire::RCODE[:noerror], answers: answers)
          else
            raise ArgumentError, "unknown decision: #{decision.inspect}"
          end
        end

        # ---------- private-ish helpers ----------

        def self.response_skeleton(query, rcode:, answers: [], authority: [], additional: [], ad: 0, aa: 0, edns_options: [])
          q = query.questions.first
          questions = [Question.new(qname: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)]
          header = Wire::Header.new(
            id: query.header.id,
            qr: 1, opcode: query.header.opcode, aa: aa, tc: 0, rd: query.header.rd, ra: 1,
            z: 0, ad: ad, cd: query.header.cd, rcode: rcode,
            qd_count: questions.length,
            an_count: answers.length,
            ns_count: authority.length,
            ar_count: additional.length + (query.edns ? 1 : 0)
          )
          edns = if query.edns
            Wire::Edns.new(
              udp_size: [query.edns.udp_size, 4096].min,
              extended_rcode: 0,
              version: 0,
              do_flag: query.edns.do_flag,
              options: edns_options.freeze
            )
          end
          Wire::Message.new(
            header: header,
            questions: questions.freeze,
            answers: answers.freeze,
            authority: authority.freeze,
            additional: additional.freeze,
            edns: edns
          )
        end

        # Every TTL the client sees is capped at positive_max_ttl (Phase 6 spec
        # D-4 / R-23), as a cache hit already is; on a miss the upstream's
        # values went out as received. RRSIGs are verified with their Original
        # TTL, so capping the TTL field does not affect validation.
        def self.build_response(state, rcode:, answers:, authority:, additional:)
          max = state.limits.positive_max_ttl
          response_skeleton(state.client_query, rcode: rcode,
            answers: cap_ttls(answers, max), authority: cap_ttls(authority, max), additional: cap_ttls(additional, max))
        end

        def self.cap_ttls(rrs, max)
          rrs.map { |rr| (rr.respond_to?(:ttl) && rr.ttl > max) ? rr.with(ttl: max) : rr }
        end
        private_class_method :cap_ttls
        private_class_method :build_response

        Question = Wire::Question

        def self.build_response_from_cache(state, entry, now = nil)
          # Age the cached RRs by the time they have spent in cache so downstream
          # caches don't re-hold them for the full original TTL (RFC 2181 §5.2).
          # The stored entry is untouched (only this served copy is decremented),
          # so the two-tier cache never double-ages. cname_answer_rrs are fresh
          # RRs accumulated during this resolution and are left as-is.
          remaining = now ? [entry.ttl - (now - entry.inserted_at).floor, 0].max : nil
          age = lambda do |rr|
            (remaining && rr.respond_to?(:with) && rr.respond_to?(:ttl)) ? rr.with(ttl: remaining) : rr
          end
          # entry.rrsig (when set) carries the DNSSEC auxiliary records that the
          # 2nd-pass validator needs to find on every cache hit (positive: RRSIGs
          # covering the answer; negative: NSEC/NSEC3 + their RRSIGs alongside
          # the SOA). Re-emitted with TTL aging so the validator sees the same
          # shape as a fresh upstream response (ADR-043, cascade 5).
          rrsigs = (entry.rrsig || []).map { |rr| age.call(rr) }
          if entry.negative
            authority = entry.negative_soa ? [age.call(entry.negative_soa)] : []
            # A chain that ended in the negative (CNAME ... then NXDOMAIN/NODATA)
            # is kept in rdata and its RRSIGs among entry.rrsig (R-17 b); those
            # go back to the answer section, the denial to the authority.
            chain_sigs, denial = rrsigs.partition { |rr| rr.is_a?(Wire::DnssecRR::RRSIG) && rr.type_covered == Wire::TYPE[:CNAME] }
            authority += denial
            # entry.negative is :nxdomain or :nodata; a NODATA must keep NOERROR
            # (only the name's absence is NXDOMAIN). Inferring from rdata.empty?
            # was wrong because both negatives store empty rdata.
            rcode = (entry.negative == :nxdomain) ? Wire::RCODE[:nxdomain] : Wire::RCODE[:noerror]
            answers = state.cname_answer_rrs + entry.rdata.map { |rr| age.call(rr) } + chain_sigs
            build_response(state, rcode: rcode, answers: answers, authority: authority, additional: [])
          else
            # A positive entry may also carry the authority's NSEC/NSEC3 proof
            # for a wildcard expansion (R-05); those go back to the authority.
            proof, sigs = rrsigs.partition { |rr| denial_proof_record?(rr) }
            answers = state.cname_answer_rrs + entry.rdata.map { |rr| age.call(rr) } + sigs
            build_response(state, rcode: Wire::RCODE[:noerror], answers: answers, authority: proof, additional: [])
          end
        end
        private_class_method :build_response_from_cache

        def self.denial_proof_record?(rr)
          rr.is_a?(Wire::DnssecRR::NSEC) || rr.is_a?(Wire::DnssecRR::NSEC3) ||
            (rr.is_a?(Wire::DnssecRR::RRSIG) && [Wire::TYPE[:NSEC], Wire::TYPE[:NSEC3]].include?(rr.type_covered))
        end
        private_class_method :denial_proof_record?

        def self.randomize_case(qname, entropy)
          out = String.new(encoding: Encoding::ASCII_8BIT)
          eidx = 0
          ebytes = entropy.bytes
          qname.each_byte do |b|
            if b.between?(0x61, 0x7A) # a-z
              bit = ebytes[eidx % ebytes.length].to_i & 1
              eidx += 1
              out << ((bit == 1) ? (b - 0x20).chr : b.chr)
            else
              out << b.chr
            end
          end
          out
        end
        private_class_method :randomize_case

        def self.build_query_packet(txid, qname, qtype, qclass, dnssec: false)
          header = Wire::Header.new(
            id: txid, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 0,
            z: 0, ad: 0, cd: 0, rcode: 0,
            qd_count: 1, an_count: 0, ns_count: 0, ar_count: (dnssec ? 1 : 0)
          )
          q = Wire::Question.new(qname: qname, qtype: qtype, qclass: qclass)
          # DNSSEC: advertise EDNS with DO=1 (RFC 6891 buffer 1232 per flag-day)
          # so authoritative servers attach RRSIG/NSEC/DNSKEY for the Chain.
          edns = if dnssec
            Wire::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
          end
          msg = Wire::Message.new(
            header: header, questions: [q].freeze,
            answers: [].freeze, authority: [].freeze, additional: [].freeze,
            edns: edns
          )
          Wire.encode(msg)
        end
        private_class_method :build_query_packet

        # Prefer an untried candidate that already has an address; only fall back
        # to an address-less one (which needs a sidequery) when no glued candidate
        # remains. This avoids spending sidequeries when usable glue is present.
        def self.pick_candidate(state)
          untried = state.current_ns_candidates.reject { |c| state.tried_ns.include?(c) }
          untried.find { |c| c.addr } || untried.first
        end
        private_class_method :pick_candidate

        def self.advance_past_candidate(state)
          c = pick_candidate(state)
          return state if c.nil?
          state.with(tried_ns: (state.tried_ns + [c]).freeze)
        end
        private_class_method :advance_past_candidate

        def self.current_zone_cut(state)
          state.current_ns_candidates.first&.zone_cut || ROOT
        end
        private_class_method :current_zone_cut

        def self.rr_name(rr)
          rr.name.downcase
        end
        private_class_method :rr_name

        # Delegates to the single source of truth in Wire (pure/wire/rr_type.rb).
        # Previously had a private case-statement that omitted DnssecRR types and
        # silently broke DNSSEC resolution end-to-end (see ADR-043).
        def self.rr_type(rr)
          Wire.rr_type(rr)
        end

        # For DS queries, the delegation we want is the PARENT's, not the child's
        # (RFC 4035 §2.4 / §5.2 — the DS RRset is published in the parent zone).
        # Looking up the closest delegation for state.qname instead of its parent
        # routes DS/example. to example.'s own NS, which correctly NODATAs the
        # query and breaks the validation chain (ADR-043). For non-DS queries,
        # or for "." / single-label DS queries (already at the root cut), use
        # qname as-is.
        def self.delegation_qname(state)
          return state.qname unless state.qtype == Wire::TYPE[:DS]
          return state.qname if state.qname == "." || !state.qname.include?(".")
          parent = state.qname.sub(/\A[^.]+\./, "")
          parent.empty? ? "." : parent
        end
        private_class_method :rr_type

        # When DNSSEC is enabled, also keep the RRSIG(s) covering this qtype (or
        # CNAME, for chained answers) so the 2nd-pass validator can find them in
        # response.answers. Without this, build_chain falls to :insecure because
        # rrset.rrsigs is empty (ADR-043, cascade 1). DNSSEC-off path is byte
        # identical to before. CNAME multi-hop RRSIG preservation is out of scope
        # (only the final hop's RRSIG is captured; ADR-043 accepted limitation).
        def self.finalize_answer(state, msg, answers)
          if state.dnssec
            rrsigs = msg.answers.select do |rr|
              rr.is_a?(Wire::DnssecRR::RRSIG) &&
                rr.name.downcase == state.qname &&
                (rr.type_covered == state.qtype || rr.type_covered == Wire::TYPE[:CNAME])
            end
            # A wildcard-expanded answer is only secure with the authority's
            # NSEC/NSEC3 proving no closer name exists (Phase 6 spec R-05), so
            # those ride along too.
            settle(state, :answer, answers + rrsigs, authority: denial_proof_records(msg))
          else
            settle(state, :answer, answers)
          end
        end
        private_class_method :finalize_answer

        # Negative responses must keep the NSEC/NSEC3 + their RRSIG (and the
        # SOA's RRSIG) alongside the SOA so the validator can authenticate the
        # denial (ADR-043, cascade 3). DNSSEC-off path is byte identical to before.
        def self.finalize_nx(state, msg, zone_cut)
          finalize_negative(state, msg, zone_cut, :nxdomain)
        end
        private_class_method :finalize_nx

        def self.finalize_nodata(state, msg, zone_cut)
          finalize_negative(state, msg, zone_cut, :nodata)
        end
        private_class_method :finalize_nodata

        # Phase 6 spec D-2 (R-17 c): a negative is final only when the authority
        # carries an SOA from the zone being asked (at or below the zone cut) that
        # is at or above qname — what a server authoritative for qname returns
        # (RFC 2308 §3). Anything else (no SOA, a sibling's or a parent's SOA from
        # a stale or lame server) is remembered and the next server is asked. If
        # no server confirms it, the client still gets the remembered negative
        # (see settle), without the SOA, so it is not cached (RFC 2308 §5).
        def self.finalize_negative(state, msg, zone_cut, kind)
          authority = preserve_denial_authority(state, msg)
          return settle(state, kind, authority) if confirming_soa?(msg, zone_cut, state.qname)
          kept = authority.reject do |rr|
            rr.is_a?(Wire::RR::SOA) || (rr.is_a?(Wire::DnssecRR::RRSIG) && rr.type_covered == Wire::TYPE[:SOA])
          end
          remembered = {kind: kind, authority: kept.freeze}.freeze
          retry_or_fallback(state.with(unconfirmed_negative: remembered), reason: :unconfirmed_negative)
        end
        private_class_method :finalize_negative

        def self.confirming_soa?(msg, zone_cut, qname)
          msg.authority.any? do |rr|
            rr.is_a?(Wire::RR::SOA) &&
              Delegation.bailiwick?(zone: zone_cut, name: rr.name) &&
              Delegation.bailiwick?(zone: rr.name, name: qname)
          end
        end
        private_class_method :confirming_soa?

        # NSEC/NSEC3 in the authority section plus the RRSIGs over them.
        def self.denial_proof_records(msg)
          nsec_types = [Wire::TYPE[:NSEC], Wire::TYPE[:NSEC3]]
          msg.authority.select do |rr|
            rr.is_a?(Wire::DnssecRR::NSEC) || rr.is_a?(Wire::DnssecRR::NSEC3) ||
              (rr.is_a?(Wire::DnssecRR::RRSIG) && nsec_types.include?(rr.type_covered))
          end
        end
        private_class_method :denial_proof_records

        def self.preserve_denial_authority(state, msg)
          if state.dnssec
            msg.authority.select do |rr|
              rr.is_a?(Wire::RR::SOA) ||
                rr.is_a?(Wire::DnssecRR::NSEC) ||
                rr.is_a?(Wire::DnssecRR::NSEC3) ||
                rr.is_a?(Wire::DnssecRR::RRSIG)
            end
          else
            msg.authority.select { |rr| rr.is_a?(Wire::RR::SOA) }
          end
        end
        private_class_method :preserve_denial_authority

        # Single chokepoint for terminal outcomes. At the top level it produces the
        # client response (or :failed); inside a sidequery (state.sidequery set) it
        # never finalizes — it folds the outcome back into the suspended parent.
        #
        # @param kind [:answer, :nxdomain, :nodata, :fail]
        # @param payload [Array<RR>|Symbol] answer RRs (:answer), authority SOA
        #   (:nxdomain/:nodata), or an rcode symbol (:fail)
        def self.settle(state, kind, payload, authority: [])
          if state.sidequery
            if kind == :answer
              rr_class = (state.qtype == Wire::TYPE[:AAAA]) ? Wire::RR::AAAA : Wire::RR::A
              addr_rrs = payload.select { |rr| rr.is_a?(rr_class) }
              resumed = resume_parent(state, addr_rrs.map(&:addr))
              # Cache the resolved NS address so later hops / queries reuse it via
              # the :need_cache pre-check (drained by next_action on the parent).
              unless addr_rrs.empty?
                key = Cache::Key.new(name_lc: state.qname, qtype: state.qtype, qclass: state.qclass)
                resumed = resumed.with(pending_cache_puts: (resumed.pending_cache_puts + [{key: key, rrs: addr_rrs}]).freeze)
              end
              return resumed
            end
            return resume_parent(state, [])
          end
          case kind
          when :answer
            # Prepend any CNAME RRs followed to get here so the client sees the
            # full chain (qname CNAME ... target, target <qtype> ...).
            resp = build_response(state, rcode: Wire::RCODE[:noerror], answers: state.cname_answer_rrs + payload, authority: authority, additional: [])
            state.with(phase: :done, final: resp)
          when :nxdomain
            resp = build_response(state, rcode: Wire::RCODE[:nxdomain], answers: state.cname_answer_rrs, authority: payload, additional: [])
            state.with(phase: :done, final: resp)
          when :nodata
            resp = build_response(state, rcode: Wire::RCODE[:noerror], answers: state.cname_answer_rrs, authority: payload, additional: [])
            state.with(phase: :done, final: resp)
          when :fail
            # If this resolution started from a cached delegation and hit an
            # infrastructure failure (servfail), the cached delegation may be
            # stale. Re-prime the current qname from the root hints once before
            # giving up. Authoritative negatives (:nxdomain/:nodata) never reach
            # here, so they are returned as-is.
            if payload == :servfail && state.started_from_delegation_cache
              return state.with(
                current_ns_candidates: state.root_hints.dup.freeze,
                minimization_progress: initial_minimization_progress(state.qname, state.qname_minimization),
                started_from_delegation_cache: false,
                depth: 0,
                sidequery_budget: state.limits.sidequery_budget,
                oob_targets_used: 0,
                tried_ns: [].freeze,
                expected_case: nil,
                phase: :need_clock
              )
            end
            # Every server of the zone failed, but one of them denied the name
            # without confirming it (D-2): that is still the best answer we have.
            negative = state.unconfirmed_negative
            if payload == :servfail && negative
              return settle(state.with(unconfirmed_negative: nil), negative[:kind], negative[:authority])
            end
            state.with(phase: :failed, final: payload)
          else
            raise "unknown settle kind: #{kind.inspect}"
          end
        end
        private_class_method :settle

        def self.follow_cname(state, cname, msg)
          new_chain = state.cname_chain + [state.qname]
          target = cname.target.downcase
          if new_chain.include?(target)
            return settle(state, :fail, :servfail)
          end
          if new_chain.length > state.limits.max_cname_chain
            return settle(state, :fail, :servfail)
          end
          # A CNAME target usually lives in a different zone, so the servers that
          # answered the previous qname have no authority over it. Restart the
          # target's resolution from the root hints. Each CNAME hop is effectively
          # a fresh name lookup, so for a top-level chain we reset the per-qname
          # work budgets too: minimization progress, delegation depth, and the
          # sidequery budget / out-of-bailiwick target counter. The total work
          # stays bounded because max_cname_chain caps the number of hops (worst
          # case max_cname_chain * sidequery_budget sidequeries). Only cname_chain
          # (the loop guard) is carried across hops. Without this reset, a long
          # chain whose hops each delegate to distinct glueless out-of-bailiwick NS
          # (e.g. console.aws.amazon.com, 6 hops to separate awsdns zones)
          # exhausts the shared budget and SERVFAILs even though each hop is cheap.
          #
          # Inside a sidequery sub-resolution (parent set) we do NOT reset the
          # budget: resume_parent propagates the sub's budget back to the parent,
          # so a reset there would refill the parent's shared budget and defeat the
          # per-resolution DoS guard. (NS hostnames should not be CNAMEs anyway.)
          top_level = state.parent.nil?
          # Phase 6 spec B-3 (R-04): the 2nd pass validates every hop, so the
          # RRSIGs over this CNAME travel with it (DO=0 clients still get them
          # stripped by DnssecValidation.apply).
          hop = [cname]
          if state.dnssec
            hop += msg.answers.select do |rr|
              rr.is_a?(Wire::DnssecRR::RRSIG) && rr.name.downcase == state.qname && rr.type_covered == Wire::TYPE[:CNAME]
            end
          end
          state.with(
            qname: target,
            cname_chain: new_chain.freeze,
            cname_answer_rrs: (state.cname_answer_rrs + hop).freeze,
            current_ns_candidates: state.root_hints.dup.freeze,
            minimization_progress: initial_minimization_progress(target, state.qname_minimization),
            depth: 0,
            sidequery_budget: top_level ? state.limits.sidequery_budget : state.sidequery_budget,
            oob_targets_used: top_level ? 0 : state.oob_targets_used,
            started_from_delegation_cache: false,
            tried_ns: [].freeze,
            expected_case: nil,
            unconfirmed_negative: nil,
            # Check the target's answer cache, then start from the closest cached
            # delegation (apply_cache_hit miss → :need_delegation), rather than
            # re-walking the whole chain from the root every hop.
            phase: :need_cache
          )
        end
        private_class_method :follow_cname

        def self.descend_referral(state, authority_ns, additional)
          new_zone_cut = authority_ns.first.name.downcase
          candidates = Delegation.candidates_from_referral(
            zone_cut: new_zone_cut,
            authority_ns: authority_ns,
            additional: additional,
            # Glue is trusted relative to the zone the responding server is
            # authoritative for (the parent), not the child being delegated.
            glue_zone: current_zone_cut(state)
          )
          if candidates.empty?
            return settle(state, :fail, :servfail)
          end
          new_depth = state.depth + 1
          if new_depth > state.limits.max_depth
            return settle(state, :fail, :servfail)
          end
          remaining_budget = state.sidequery_budget - 1
          if remaining_budget < 0
            return settle(state, :fail, :servfail)
          end
          # QMin: advance one progress label every time an intermediate stage
          # produced a referral. At final stage the progress stays put so we
          # continue iterating the same qname/qtype against the deeper NS.
          new_progress = intermediate_stage?(state) ? state.minimization_progress + 1 : state.minimization_progress
          puts_ = referral_cache_puts(
            zone_cut: new_zone_cut, authority_ns: authority_ns, additional: additional,
            glue_zone: current_zone_cut(state), qclass: state.qclass
          )
          state.with(
            current_ns_candidates: candidates.freeze,
            tried_ns: [].freeze,
            depth: new_depth,
            sidequery_budget: remaining_budget,
            minimization_progress: new_progress,
            expected_case: nil,
            pending_cache_puts: (state.pending_cache_puts + puts_).freeze,
            # A server of this zone sent us further down, so it knew better
            # than whichever one denied the name.
            unconfirmed_negative: nil,
            phase: :need_clock
          )
        end
        private_class_method :descend_referral

        # Delegation-cache writes for a referral: the full NS RRset under the child
        # zone cut, plus each in-bailiwick glue address grouped by (ns_name, type).
        # Returned as {key:, rrs:} entries for pending_cache_puts. Glue trust uses
        # the same bailiwick rule as Delegation.candidates_from_referral.
        def self.referral_cache_puts(zone_cut:, authority_ns:, additional:, glue_zone:, qclass:)
          puts_ = [{key: Cache::Key.new(name_lc: zone_cut, qtype: Wire::TYPE[:NS], qclass: qclass), rrs: authority_ns}]
          ns_names = authority_ns.map { |rr| rr.nsdname.downcase }.uniq
          grouped = {}
          additional.each do |rr|
            next unless rr.is_a?(Wire::RR::A) || rr.is_a?(Wire::RR::AAAA)
            name = rr.name.downcase
            next unless ns_names.include?(name)
            next unless Delegation.bailiwick?(zone: glue_zone, name: name)
            t = rr.is_a?(Wire::RR::AAAA) ? Wire::TYPE[:AAAA] : Wire::TYPE[:A]
            (grouped[[name, t]] ||= []) << rr
          end
          grouped.each do |(name, t), rrs|
            puts_ << {key: Cache::Key.new(name_lc: name, qtype: t, qclass: qclass), rrs: rrs}
          end
          puts_
        end
        private_class_method :referral_cache_puts

        # QNAME-minimization: the minimized name exists but is not a zone cut
        # (empty non-terminal / NODATA at an interior label). Reveal one more
        # label and re-ask the SAME current servers; consumes a sidequery step.
        def self.advance_minimization(state)
          remaining = state.sidequery_budget - 1
          return settle(state, :fail, :servfail) if remaining < 0
          state.with(
            minimization_progress: state.minimization_progress + 1,
            sidequery_budget: remaining,
            tried_ns: [].freeze,
            expected_case: nil,
            phase: :need_clock
          )
        end
        private_class_method :advance_minimization

        # QNAME-minimization: an intermediate minimized (NS-type) query returned
        # NXDOMAIN. Because awsdns/Route53 answer NXDOMAIN for empty non-terminals
        # instead of NODATA, this is not proof the full name is absent. Jump
        # straight to the final stage (full qname + client qtype) and re-ask the
        # SAME servers; a genuine NXDOMAIN resurfaces there authoritatively
        # (RFC 9156 §2.4.1). Consumes a sidequery step to bound the work.
        def self.fallback_to_full_qname(state)
          remaining = state.sidequery_budget - 1
          return settle(state, :fail, :servfail) if remaining < 0
          full_labels = state.qname.chomp(".").split(".")
          state.with(
            minimization_progress: full_labels.length - 1,
            sidequery_budget: remaining,
            tried_ns: [].freeze,
            expected_case: nil,
            phase: :need_clock
          )
        end
        private_class_method :fallback_to_full_qname

        def self.retry_or_fallback(state, reason:)
          remaining = state.sidequery_budget - 1
          if remaining < 0
            return settle(state, :fail, :servfail)
          end
          # Mark EVERY candidate sharing the just-queried address as tried — not
          # just the first match. Multiple NS names in one delegation commonly
          # resolve to the same IP (e.g. ns / ns2.namedserver.net share an
          # address). Matching only the first candidate by addr can mark a
          # different (already-tried) candidate than the one actually queried,
          # leaving the in-flight candidate untried; pick_candidate then reselects
          # the same failing IP forever and never advances to the remaining
          # glueless NS names, ending in a total-timeout SERVFAIL.
          same_addr = state.inflight_addr ? state.current_ns_candidates.select { |c| c.addr == state.inflight_addr } : []
          new_tried = same_addr.empty? ? state.tried_ns : (state.tried_ns + same_addr).freeze
          if state.current_ns_candidates.any? { |c| !new_tried.include?(c) }
            state.with(
              tried_ns: new_tried,
              sidequery_budget: remaining,
              expected_case: nil,
              phase: :need_clock
            )
          else
            settle(state.with(tried_ns: new_tried, sidequery_budget: remaining), :fail, :servfail)
          end
        end
        private_class_method :retry_or_fallback

        # Begin (or skip) a sidequery for an address-less NS candidate. Guards:
        #   - in-domain glueless NS (resolving it needs its own zone) → cache
        #     lookup only; skipped on a miss (Phase 6 spec D-4)
        #   - an ancestor is already resolving this name (cycle) → skip
        #   - max_out_of_bailiwick_target reached → skip
        #   - sidequery_budget exhausted → fail (folds to parent if we are a sub)
        # When skipping we advance past the candidate and retry the same step.
        def self.start_sidequery(state, candidate, bytes)
          # Phase 6 spec D-4 (R-20): an in-zone NS with no glue cannot be
          # resolved through its own zone, but its address may already be in
          # the cache (an answer, or glue from another referral). Look there
          # only — no upstream query, no budget — and drop it on a miss.
          if Delegation.bailiwick?(zone: candidate.zone_cut, name: candidate.name)
            return build_sidequery_state(
              ns_name: candidate.name, family: :A, parent: state,
              budget: state.sidequery_budget, oob: state.oob_targets_used, cache_only: true
            )
          end
          if ancestor_resolving?(state, candidate.name) ||
              state.oob_targets_used >= state.limits.max_out_of_bailiwick_target
            return apply_random_bytes(advance_past_candidate(state), bytes)
          end
          remaining = state.sidequery_budget - 1
          return settle(state, :fail, :servfail) if remaining < 0
          build_sidequery_state(
            ns_name: candidate.name, family: :A, parent: state,
            budget: remaining, oob: state.oob_targets_used + 1
          )
        end
        private_class_method :start_sidequery

        def self.ancestor_resolving?(state, name)
          cur = state
          while cur
            return true if cur.qname == name
            cur = cur.parent
          end
          false
        end
        private_class_method :ancestor_resolving?

        # Fold a finished sidequery back into the suspended parent. `addrs` are the
        # NS addresses found (empty on failure/NXDOMAIN/NODATA). Shared budget and
        # oob counter are propagated back from the sub.
        def self.resume_parent(sub, addrs)
          parent = sub.parent
          sq = sub.sidequery
          budget = sub.sidequery_budget
          oob = sub.oob_targets_used

          if !addrs.empty?
            ns_name = sq[:ns_name]
            candidates = parent.current_ns_candidates.flat_map do |c|
              if c.name == ns_name && c.addr.nil?
                addrs.map { |a| NSCandidate.new(name: c.name, addr: a, ttl: c.ttl, zone_cut: c.zone_cut) }
              else
                [c]
              end
            end
            parent.with(
              current_ns_candidates: candidates.freeze,
              sidequery_budget: budget,
              oob_targets_used: oob,
              expected_case: nil,
              phase: :need_clock
            )
          elsif sq[:family] == :A
            # No A address — fall back to AAAA for the same NS name.
            build_sidequery_state(ns_name: sq[:ns_name], family: :AAAA, parent: parent, budget: budget, oob: oob, cache_only: sq[:cache_only])
          else
            # Neither A nor AAAA — this NS is unresolvable; drop it and continue.
            tried = parent.current_ns_candidates.select { |c| c.name == sq[:ns_name] && c.addr.nil? }
            parent.with(
              tried_ns: (parent.tried_ns + tried).freeze,
              sidequery_budget: budget,
              oob_targets_used: oob,
              expected_case: nil,
              phase: :need_clock
            )
          end
        end
        private_class_method :resume_parent

        # Construct a sub-resolution State for an NS name's address. Starts at
        # :need_cache so it first consults the NS-address answer cache (folding a
        # hit straight back to the parent via apply_cache_hit) and otherwise starts
        # from the closest cached delegation. Inherits the parent's root hints,
        # minimization policy, and shared budget pool.
        def self.build_sidequery_state(ns_name:, family:, parent:, budget:, oob:, cache_only: false)
          qtype = (family == :AAAA) ? Wire::TYPE[:AAAA] : Wire::TYPE[:A]
          State.new(
            client_query: build_subquery_message(ns_name, qtype, parent.qclass),
            qname: ns_name,
            qtype: qtype,
            qclass: parent.qclass,
            current_ns_candidates: parent.root_hints.dup.freeze,
            tried_ns: [].freeze,
            root_hints: parent.root_hints,
            qname_minimization: parent.qname_minimization,
            cname_chain: [].freeze,
            cname_answer_rrs: [].freeze,
            minimization_progress: initial_minimization_progress(ns_name, parent.qname_minimization),
            pending_validation: nil,
            expected_case: nil,
            depth: 0,
            sidequery_budget: budget,
            now: nil,
            limits: parent.limits,
            phase: :need_cache,
            pending: nil,
            final: nil,
            last_sent_tx: nil,
            inflight_addr: nil,
            parent: parent,
            oob_targets_used: oob,
            sidequery: {ns_name: ns_name, family: family, cache_only: cache_only}.freeze,
            pending_cache_puts: [].freeze,
            started_from_delegation_cache: false,
            dnssec: parent.dnssec,
            unconfirmed_negative: nil
          )
        end
        private_class_method :build_sidequery_state

        def self.build_subquery_message(qname, qtype, qclass)
          Wire::Message.new(
            header: Wire::Header.new(
              id: 0, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 0,
              z: 0, ad: 0, cd: 0, rcode: 0,
              qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
            ),
            questions: [Wire::Question.new(qname: qname, qtype: qtype, qclass: qclass)].freeze,
            answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
          )
        end
        private_class_method :build_subquery_message
      end
    end
  end
end
