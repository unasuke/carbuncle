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
          :inflight_addr # address of currently-inflight upstream query
        )

        ROOT = "."

        # Build initial State from a client query Message.
        # @param query [Wire::Message]
        # @param limits [Shared::Limits]
        # @param root_hints [Array<NSCandidate>]
        # @param qname_minimization [Boolean] true to enable RFC 9156 QNAME
        #   minimization (Phase 1 RactorEngine default). false (the historical
        #   default) keeps the State at "final stage" so the outgoing query is
        #   always the full qname — compatible with Phase 0 SyncDriver and tests.
        # @return [State]
        def self.initial(query:, limits:, root_hints:, qname_minimization: false)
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
            inflight_addr: nil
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
          case state.phase
          when :need_cache
            [:cache_lookup, Cache::Key.new(name_lc: state.qname, qtype: state.qtype, qclass: state.qclass)]
          when :need_clock
            [:now]
          when :need_random
            [:random_bytes, 18]
          when :need_query
            [:query_ns, state.pending.fetch(:addr), state.pending.fetch(:packet)]
          when :done
            [:done, state.final]
          when :failed
            [:fail, state.final]
          else
            raise "unexpected phase: #{state.phase.inspect}"
          end
        end

        # @param state [State]
        # @param entry [Cache::Entry, nil]
        def self.apply_cache_hit(state, entry)
          if entry
            response = build_response_from_cache(state, entry)
            state.with(phase: :done, final: response)
          else
            state.with(phase: :need_clock)
          end
        end

        # @param state [State]
        # @param now [Float] monotonic seconds
        def self.apply_clock(state, now)
          state.with(now: now, phase: :need_random)
        end

        # @param state [State]
        # @param bytes [String] 18 bytes (2 TxID + 2 source port + rest 0x20 entropy)
        def self.apply_random_bytes(state, bytes)
          raise ArgumentError, "need >= 4 random bytes" if bytes.bytesize < 4
          tx = bytes.byteslice(0, 2).unpack1("n")
          entropy = bytes.byteslice(4, bytes.bytesize - 4) || +""
          outgoing_qname, outgoing_qtype = outgoing_question(state)
          expected_case = randomize_case(outgoing_qname, entropy)
          next_candidate = pick_candidate(state)
          if next_candidate.nil?
            return state.with(phase: :failed, final: :servfail)
          end
          unless next_candidate.addr
            # Need to resolve NS address first; Phase 0 simplification: skip such candidate.
            return apply_random_bytes(advance_past_candidate(state), bytes)
          end
          packet = build_query_packet(tx, expected_case, outgoing_qtype, state.qclass)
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

          zone_cut = current_zone_cut(state)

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
          end

          rcode = msg.header.rcode

          if rcode == Wire::RCODE[:nxdomain]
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
            return follow_cname(state, cname)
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

        def self.response_skeleton(query, rcode:, answers: [], authority: [], additional: [])
          q = query.questions.first
          questions = [Question.new(qname: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)]
          header = Wire::Header.new(
            id: query.header.id,
            qr: 1, opcode: query.header.opcode, aa: 0, tc: 0, rd: query.header.rd, ra: 1,
            z: 0, ad: 0, cd: 0, rcode: rcode,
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
              options: [].freeze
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

        def self.build_response(state, rcode:, answers:, authority:, additional:)
          response_skeleton(state.client_query, rcode: rcode, answers: answers, authority: authority, additional: additional)
        end
        private_class_method :build_response

        Question = Wire::Question

        def self.build_response_from_cache(state, entry)
          if entry.negative
            authority = entry.negative_soa ? [entry.negative_soa] : []
            rcode = entry.rdata.empty? ? Wire::RCODE[:nxdomain] : Wire::RCODE[:noerror]
            build_response(state, rcode: rcode, answers: [], authority: authority, additional: [])
          else
            build_response(state, rcode: Wire::RCODE[:noerror], answers: entry.rdata, authority: [], additional: [])
          end
        end
        private_class_method :build_response_from_cache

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

        def self.build_query_packet(txid, qname, qtype, qclass)
          header = Wire::Header.new(
            id: txid, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 0,
            z: 0, ad: 0, cd: 0, rcode: 0,
            qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
          )
          q = Wire::Question.new(qname: qname, qtype: qtype, qclass: qclass)
          msg = Wire::Message.new(
            header: header, questions: [q].freeze,
            answers: [].freeze, authority: [].freeze, additional: [].freeze,
            edns: nil
          )
          Wire.encode(msg)
        end
        private_class_method :build_query_packet

        def self.pick_candidate(state)
          state.current_ns_candidates.find { |c| !state.tried_ns.include?(c) }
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

        def self.rr_type(rr)
          case rr
          when Wire::RR::A then Wire::TYPE[:A]
          when Wire::RR::AAAA then Wire::TYPE[:AAAA]
          when Wire::RR::NS then Wire::TYPE[:NS]
          when Wire::RR::CNAME then Wire::TYPE[:CNAME]
          when Wire::RR::SOA then Wire::TYPE[:SOA]
          when Wire::RR::PTR then Wire::TYPE[:PTR]
          when Wire::RR::MX then Wire::TYPE[:MX]
          when Wire::RR::TXT then Wire::TYPE[:TXT]
          when Wire::RR::SRV then Wire::TYPE[:SRV]
          when Wire::RR::Unknown then rr.type
          else 0
          end
        end
        private_class_method :rr_type

        def self.finalize_answer(state, _msg, answers)
          # Prepend any CNAME RRs followed to get here so the client sees the
          # full chain (qname CNAME ... target, target <qtype> ...).
          full = state.cname_answer_rrs + answers
          response = build_response(state, rcode: Wire::RCODE[:noerror], answers: full, authority: [], additional: [])
          state.with(phase: :done, final: response)
        end
        private_class_method :finalize_answer

        def self.finalize_nx(state, msg, _zone_cut)
          authority = msg.authority.select { |rr| rr.is_a?(Wire::RR::SOA) }
          response = build_response(state, rcode: Wire::RCODE[:nxdomain], answers: state.cname_answer_rrs, authority: authority, additional: [])
          state.with(phase: :done, final: response)
        end
        private_class_method :finalize_nx

        def self.finalize_nodata(state, msg, _zone_cut)
          authority = msg.authority.select { |rr| rr.is_a?(Wire::RR::SOA) }
          response = build_response(state, rcode: Wire::RCODE[:noerror], answers: state.cname_answer_rrs, authority: authority, additional: [])
          state.with(phase: :done, final: response)
        end
        private_class_method :finalize_nodata

        def self.follow_cname(state, cname)
          new_chain = state.cname_chain + [state.qname]
          target = cname.target.downcase
          if new_chain.include?(target)
            return state.with(phase: :failed, final: :servfail)
          end
          if new_chain.length > state.limits.max_cname_chain
            return state.with(phase: :failed, final: :servfail)
          end
          # A CNAME target usually lives in a different zone, so the servers that
          # answered the previous qname have no authority over it. Restart the
          # target's resolution from the root hints (resetting the per-qname
          # minimization progress and delegation depth), and accumulate the CNAME
          # RR so the eventual answer carries the full chain back to the client.
          # cname_chain (loop guard) and sidequery_budget (shared per-query DoS
          # budget) are preserved across hops.
          state.with(
            qname: target,
            cname_chain: new_chain.freeze,
            cname_answer_rrs: (state.cname_answer_rrs + [cname]).freeze,
            current_ns_candidates: state.root_hints.dup.freeze,
            minimization_progress: initial_minimization_progress(target, state.qname_minimization),
            depth: 0,
            tried_ns: [].freeze,
            expected_case: nil,
            phase: :need_clock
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
            return state.with(phase: :failed, final: :servfail)
          end
          new_depth = state.depth + 1
          if new_depth > state.limits.max_depth
            return state.with(phase: :failed, final: :servfail)
          end
          remaining_budget = state.sidequery_budget - 1
          if remaining_budget < 0
            return state.with(phase: :failed, final: :servfail)
          end
          # QMin: advance one progress label every time an intermediate stage
          # produced a referral. At final stage the progress stays put so we
          # continue iterating the same qname/qtype against the deeper NS.
          new_progress = intermediate_stage?(state) ? state.minimization_progress + 1 : state.minimization_progress
          state.with(
            current_ns_candidates: candidates.freeze,
            tried_ns: [].freeze,
            depth: new_depth,
            sidequery_budget: remaining_budget,
            minimization_progress: new_progress,
            expected_case: nil,
            phase: :need_clock
          )
        end
        private_class_method :descend_referral

        def self.retry_or_fallback(state, reason:)
          remaining = state.sidequery_budget - 1
          if remaining < 0
            return state.with(phase: :failed, final: :servfail)
          end
          # Mark current NS as tried; if more candidates remain, retry; else fail.
          current = state.current_ns_candidates.find { |c| c.addr == state.inflight_addr }
          new_tried = current ? (state.tried_ns + [current]).freeze : state.tried_ns
          if state.current_ns_candidates.any? { |c| !new_tried.include?(c) }
            state.with(
              tried_ns: new_tried,
              sidequery_budget: remaining,
              expected_case: nil,
              phase: :need_clock
            )
          else
            state.with(
              tried_ns: new_tried,
              sidequery_budget: remaining,
              phase: :failed,
              final: :servfail
            )
          end
        end
        private_class_method :retry_or_fallback
      end
    end
  end
end
