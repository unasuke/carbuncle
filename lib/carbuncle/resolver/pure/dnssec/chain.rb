# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # Independent chain-of-trust state machine (design doc ADR-033). Run by
        # each engine's driver as a 2nd pass after normal resolution: it walks
        # top-down from a trust anchor (root) to the answer's signer zone,
        # establishing each zone's apex DNSKEY via DS, then verifies the answer
        # (or its denial-of-existence proof).
        #
        # It is a pure functional state machine like Pure::Iterative: callers
        # drive it with next_action(state) and feed results back through the
        # apply_* methods. Two effect kinds are emitted (ADR-033):
        #   [:fetch_rrset, name, type]  -> driver does a DO=1 recursive resolve
        #                                  (no nested DNSSEC) and returns a Fetch
        #   [:verify, label, canonical_bytes, rrsig, dnskey_set]
        #                               -> driver runs Pure::DNSSEC.validate_rrset
        #                                  (sync) or the Validator Pool (Ractor)
        #   [:done, dnssec_state, reason]
        #
        # dnssec_state is :secure | :insecure | :bogus. ("indeterminate" is for
        # CD=1 passthrough, decided by the driver before starting a Chain.)
        module Chain
          # An RRset plus its covering RRSIG(s): the unit the Chain verifies.
          RRSet = Data.define(:owner, :type, :rrs, :rrsigs)

          # Driver's answer to [:fetch_rrset]. Either `rrset` is present (the
          # records + RRSIG were found) or `denial` carries the NSEC/NSEC3 RRsets
          # that authenticate a NODATA/NXDOMAIN (used for absent DS).
          Fetch = Data.define(:rrset, :denial) do
            def found? = !rrset.nil?
          end

          State = Data.define(
            :query,           # {qname:, qtype:, qclass:}
            :kind,            # :positive | :negative
            :answer,          # RRSet (positive) — the RRset to finally verify
            :denial,          # Array<RRSet> — NSEC/NSEC3 proof RRsets (negative), or
            # the authority's proofs for a wildcard-expanded positive answer
            :signer_zone,     # zone whose apex DNSKEY signs the answer/denial
            :trust_anchors,   # TrustAnchor::Anchors
            :now, :limits,
            :zones,           # ordered boundary list ["." , "org.", "example.org."]
            :zi,              # index into zones currently being established
            :phase,           # :establish_dnskey | :verify_dnskey | :verify_ds |
            # :verify_answer | :verify_denial | :done
            :current_keys,    # Array<DNSKEY> trusted at the deepest secure zone
            :secure,          # bool — still on a secure chain?
            :scratch,         # transient per-step data
            :verify_count,    # verifications run for [:verify] effects (KeyTrap
            # backstop); one the driver answered from earlier in the same
            # resolution costs nothing and is not counted
            :result          # nil | {state:, reason:}
          )

          module_function

          # @param trust_anchors [TrustAnchor::Anchors]
          # @param denial [Array<RRSet>, nil] negative: the proof; positive: the
          #   authority's NSEC/NSEC3 (only consulted for a wildcard expansion)
          def start(query:, kind:, trust_anchors:, now:, answer: nil, denial: nil, limits: Shared::LIMITS_V0)
            denial ||= []
            # R-02 (Phase 6 spec B-1): an RRSIG counts only if its signer is the
            # owner or one of its ancestors. A signature by some other zone's key
            # is dropped, not trusted and not fatal — a forger could otherwise
            # turn any unsigned name into a SERVFAIL by adding one.
            signed_before = (kind == :positive) ? !answer.rrsigs.empty? : denial.any? { |s| !s.rrsigs.empty? }
            answer = own_signers(answer) if kind == :positive
            denial = denial.map { |s| own_signers(s) }
            rrsigs = (kind == :positive) ? answer.rrsigs : denial.flat_map(&:rrsigs)
            signer = rrsigs.first&.signer_name
            if signer.nil?
              reason = signed_before ? :signer_mismatch : :no_rrsig
              dnssec_state = signed_before ? :bogus : :insecure
              return done_state(query, kind, trust_anchors, now, limits, dnssec_state, reason)
            end
            signer = normalize(signer)

            State.new(
              query: query, kind: kind, answer: answer, denial: denial,
              signer_zone: signer, trust_anchors: trust_anchors, now: now, limits: limits,
              zones: zone_boundaries(signer, trust_anchors).freeze, zi: 0,
              phase: :establish_dnskey, current_keys: [].freeze, secure: true,
              scratch: {}.freeze, verify_count: 0, result: nil
            )
          end

          # Phase 6 spec B-4 (R-01) / ADR-067: an RRset (or negative answer)
          # arrived without usable signatures. That is only `insecure` if the
          # parent authenticates that no DS exists at the zone cut above the
          # name; otherwise the zone is signed and the signatures were stripped.
          # Walk DS label by label from the trust anchor down to `owner`:
          # an unsigned delegation ends in :insecure, reaching `owner` with
          # secure keys still in hand ends in :bogus (:rrsigs_missing).
          def start_unsigned(query:, owner:, trust_anchors:, now:, limits: Shared::LIMITS_V0)
            owner = normalize(owner)
            State.new(
              query: query, kind: :unsigned, answer: nil, denial: [].freeze,
              signer_zone: owner, trust_anchors: trust_anchors, now: now, limits: limits,
              zones: zone_boundaries(owner, trust_anchors).freeze, zi: 0,
              phase: :establish_dnskey, current_keys: [].freeze, secure: true,
              scratch: {}.freeze, verify_count: 0, result: nil
            )
          end

          # === driver interface ==============================================

          def next_action(state)
            return [:done, state.result[:state], state.result[:reason]] if state.result

            case state.phase
            when :establish_dnskey then action_establish_dnskey(state)
            when :verify_ds then verify_action(state, state.scratch[:ds_rrset], state.current_keys, :verify_ds)
            when :verify_dnskey then verify_action(state, state.scratch[:dnskey_rrset], state.scratch[:ds_matched_keys], :verify_dnskey)
            when :verify_ds_denial then verify_action(state, state.scratch[:denial_rrset], state.current_keys, :verify_ds_denial)
            when :verify_answer then verify_action(state, state.answer, state.current_keys, :verify_answer)
            when :verify_denial then verify_action(state, state.scratch[:denial_rrset], state.current_keys, :verify_denial)
            else
              [:done, :bogus, :internal_error]
            end
          end

          # Establish the apex DNSKEY for zones[zi].
          def action_establish_dnskey(state)
            zone = state.zones[state.zi]
            if zone == "." && !state.trust_anchors.for(".")[:dnskeys].empty?
              # Root anchor in DNSKEY form: directly trusted, no fetch.
              return [:fetch_rrset, ".", :DNSKEY] # still fetch to get the live RRset
            end
            if zone == "."
              [:fetch_rrset, ".", :DNSKEY] # verify against anchor DS
            elsif state.scratch[:ds_for] == zone
              [:fetch_rrset, zone, :DNSKEY]
            else
              [:fetch_rrset, zone, :DS]
            end
          end

          def verify_action(state, rrset, dnskey_set, _tag)
            # KeyTrap backstop: cap resolution-wide signature verifications.
            return [:done, :bogus, :sig_verify_exceeded] if state.verify_count >= state.limits.dnssec_max_sig_verify
            rrsig = rrsig_candidates(rrset, dnskey_set)[state.scratch[:sig_idx] || 0]
            return [:done, :bogus, :rrsigs_missing] if rrsig.nil?
            canonical = Pure::DNSSEC.rrset_canonical_bytes(rrset.rrs, rrsig)
            [:verify, state.phase, canonical, rrsig, dnskey_set]
          rescue ArgumentError
            [:done, :bogus, :labels_invalid]
          end

          # === apply fetch result ============================================

          # @param fetch [Fetch]
          def apply_fetch(state, fetch)
            zone = state.zones[state.zi]
            case state.phase
            when :establish_dnskey
              if waiting_for_ds?(state, zone)
                apply_ds_fetch(state, fetch)
              else
                apply_dnskey_fetch(state, fetch)
              end
            else
              state.with(result: {state: :bogus, reason: :internal_error})
            end
          end

          def waiting_for_ds?(state, zone)
            zone != "." && state.scratch[:ds_for] != zone
          end

          def apply_ds_fetch(state, fetch)
            zone = state.zones[state.zi]
            if fetch.found?
              # Secure delegation: verify the DS RRset with the parent keys next.
              state.with(phase: :verify_ds, scratch: state.scratch.merge(ds_rrset: fetch.rrset, ds_for: zone))
            elsif fetch.denial && !fetch.denial.empty?
              # Authenticated NODATA-DS: the subtree is unsigned from here down.
              # Verify the denial proof (signed by the parent) before trusting it.
              state.with(phase: :verify_ds_denial,
                scratch: state.scratch.merge(denial_rrset: fetch.denial.first, denial_all: fetch.denial, ds_for: zone, insecure_from: zone))
            else
              state.with(result: {state: :bogus, reason: :ds_missing})
            end
          end

          def apply_dnskey_fetch(state, fetch)
            zone = state.zones[state.zi]
            return state.with(result: {state: :bogus, reason: :dnskey_missing}) unless fetch.found?
            dnskeys = fetch.rrset.rrs
            ds_set = ds_set_for(state, zone).select { |ds| Pure::DNSSEC.supported_ds?(ds) }
            matched = dnskeys.select { |k| ds_set.any? { |ds| Pure::DNSSEC.ds_matches?(ds, k) } }
            # B-8: every supported DS points at a key too large to verify with —
            # the same as an unsupported algorithm. The DNSKEY RRset is not yet
            # authenticated, so decide only from what the DS hashes vouch for:
            # each DS must find its key here. A DS whose key is missing (an
            # attacker may have stripped the usable one) is no downgrade.
            if insecure_by_key_size?(ds_set, dnskeys, state.limits)
              return state.with(result: {state: :insecure, reason: :unsupported_key_size})
            end
            matched = matched.select { |k| Pure::DNSSEC.usable_key?(k, state.limits) }
            if ds_set.empty? && zone == "." && !state.trust_anchors.for(".")[:dnskeys].empty?
              # DNSKEY-form root anchor: trust the configured keys directly, but
              # still require the fetched apex RRset to be signed by one of them.
              matched = state.trust_anchors.for(".")[:dnskeys]
            end
            return state.with(result: {state: :bogus, reason: :dnskey_missing}) if matched.empty?
            state.with(phase: :verify_dnskey,
              scratch: state.scratch.merge(dnskey_rrset: fetch.rrset, ds_matched_keys: matched.freeze, established_keys: dnskeys.freeze))
          end

          def insecure_by_key_size?(ds_set, dnskeys, limits)
            return false if ds_set.empty?
            ds_set.all? do |ds|
              key = dnskeys.find { |k| Pure::DNSSEC.ds_matches?(ds, k) }
              key && !Pure::DNSSEC.usable_key?(key, limits)
            end
          end

          # DS set used to validate zones[zi]'s DNSKEY: the parent's fetched DS,
          # or (for root) the trust anchor DS.
          def ds_set_for(state, zone)
            if zone == "."
              state.trust_anchors.for(".")[:ds]
            else
              state.scratch[:ds_rrset]&.rrs || []
            end
          end

          # === apply verify result ===========================================

          # @param result [[:secure]] | [[:bogus, Symbol]]
          # @param counted [Boolean] false when the driver reused the result of
          #   an identical verification it already ran (no new work, so no
          #   charge against dnssec_max_sig_verify)
          def apply_verify(state, result, counted: true)
            state = state.with(verify_count: state.verify_count + 1) if counted
            ok = (result.first == :secure)
            reason = result[1]
            # R-12: a failed signature is not the end while another RRSIG over
            # the same RRset matches the keys — try it (within the KeyTrap
            # budget, which verify_action enforces).
            idx = state.scratch[:sig_idx] || 0
            if !ok && idx + 1 < rrsig_candidates(*verify_target(state)).length
              return state.with(scratch: state.scratch.merge(sig_idx: idx + 1))
            end
            used = rrsig_candidates(*verify_target(state))[idx]
            state = state.with(scratch: state.scratch.except(:sig_idx))
            case state.phase
            when :verify_ds
              return bogus(state, reason || :ds_bogus) unless ok
              # B-7 (RFC 4035 §5.2, RFC 6840 §5.2): a zone whose DS records all
              # use an algorithm or digest we cannot check is treated as unsigned.
              if state.scratch[:ds_rrset].rrs.none? { |ds| Pure::DNSSEC.supported_ds?(ds) }
                return state.with(result: {state: :insecure, reason: :unsupported_algorithm})
              end
              # DS RRset authenticated; now fetch + validate the child DNSKEY.
              state.with(phase: :establish_dnskey)
            when :verify_dnskey
              return bogus(state, reason || :dnskey_bogus) unless ok
              advance_zone(state.with(current_keys: state.scratch[:established_keys]))
            when :verify_ds_denial
              return bogus(state, reason || :ds_denial_bogus) unless ok
              verify_more_or(state, :ds_denial) { confirm_insecure_delegation(state) }
            when :verify_answer
              return bogus(state, reason || :answer_bogus) unless ok
              wildcard_expanded?(state.answer, used) ? start_wildcard_proof(state, used) : secure(state)
            when :verify_denial
              return bogus(state, reason || :denial_bogus) unless ok
              verify_more_or(state, :denial) { confirm_denial(state) }
            else
              bogus(state, :internal_error)
            end
          end

          # The [rrset, keys] the current verify phase checks (mirrors next_action).
          def verify_target(state)
            case state.phase
            when :verify_ds then [state.scratch[:ds_rrset], state.current_keys]
            when :verify_dnskey then [state.scratch[:dnskey_rrset], state.scratch[:ds_matched_keys]]
            when :verify_ds_denial, :verify_denial then [state.scratch[:denial_rrset], state.current_keys]
            when :verify_answer then [state.answer, state.current_keys]
            else [nil, []]
            end
          end

          # R-05: the RRSIG's Labels field is shorter than the owner name, so the
          # answer came from a wildcard (RFC 4035 §5.3.4).
          def wildcard_expanded?(rrset, rrsig)
            return false if rrset.nil? || rrsig.nil?
            labels = Denial.canonical_labels(rrset.owner)
            # Asking for "*.example." itself: Labels omits the "*" (RFC 4034
            # §3.1.3), but nothing was expanded.
            return false if labels.first == "*" && rrsig.labels == labels.length - 1
            rrsig.labels < labels.length
          end

          # A wildcard answer is secure only once the authority's NSEC/NSEC3 show
          # that no closer name exists. Verify those RRsets' signatures first,
          # then check the proof's structure in confirm_denial.
          def start_wildcard_proof(state, rrsig)
            return bogus(state, :wildcard_proof_missing) if state.denial.empty?
            labels = Denial.canonical_labels(state.answer.owner).last(rrsig.labels)
            encloser = labels.empty? ? "." : labels.join(".") + "."
            state.with(phase: :verify_denial,
              scratch: state.scratch.merge(denial_remaining: state.denial.freeze, denial_rrset: state.denial.first,
                wildcard_encloser: encloser))
          end

          # Verify each RRset in a denial set before checking proof structure.
          def verify_more_or(state, which)
            remaining = state.scratch[:"#{which}_remaining"] || pending_denial_rrsets(state, which)
            rest = remaining[1..] || []
            if rest.empty?
              yield
            else
              state.with(scratch: state.scratch.merge("#{which}_remaining": rest.freeze, denial_rrset: rest.first))
            end
          end

          def pending_denial_rrsets(state, which)
            (which == :ds_denial) ? state.scratch[:denial_all] : state.denial
          end

          # === transitions ===================================================

          def advance_zone(state)
            nxt = state.zi + 1
            if nxt >= state.zones.length
              start_final_verification(state.with(zi: state.zi))
            else
              state.with(zi: nxt, phase: :establish_dnskey,
                scratch: state.scratch.except(:ds_rrset, :ds_for, :dnskey_rrset, :ds_matched_keys, :established_keys).freeze)
            end
          end

          def start_final_verification(state)
            # Secure keys all the way down to an owner that came back unsigned:
            # the signatures were stripped (EDE 10).
            return bogus(state, :rrsigs_missing) if state.kind == :unsigned
            if state.kind == :positive
              state.with(phase: :verify_answer)
            else
              first = state.denial.first
              state.with(phase: :verify_denial, scratch: state.scratch.merge(denial_remaining: state.denial.freeze, denial_rrset: first))
            end
          end

          def confirm_insecure_delegation(state)
            # The parent authenticated that no DS exists at this name. What that
            # means depends on whether the name is a zone cut at all (Phase 6
            # spec B-2, R-03): only an NSEC/NSEC3 with NS and without SOA (or an
            # Opt-Out span) is an unsigned delegation.
            zone = state.scratch[:insecure_from]
            rrs = state.scratch[:denial_all].flat_map(&:rrs)
            case Denial.ds_absence(rrs, zone, parent_zone(zone), limits: state.limits)
            when :unsigned_delegation, :insecure_delegation
              # Insecure from here down: the final answer cannot be secure.
              state.with(result: {state: :insecure, reason: :unsigned_delegation})
            when :not_a_cut
              step_over(state, zone)
            else
              bogus(state, :ds_denial_invalid)
            end
          end

          # `zone` turned out not to be a zone cut (an empty non-terminal, a
          # host, or a name the parent says does not exist): keep the keys we
          # have and move on to the next label. If it was the signer itself,
          # the RRSIG named something that is no zone.
          def step_over(state, zone)
            # Walking toward an unsigned answer's owner, the owner itself is
            # usually a host: nothing odd about it not being a cut.
            return bogus(state, :signer_not_a_zone) if zone == state.signer_zone && state.kind != :unsigned
            advance_zone(state.with(scratch: state.scratch.except(:denial_rrset, :denial_all, :ds_denial_remaining, :insecure_from)))
          end

          def confirm_denial(state)
            return confirm_wildcard_proof(state) if state.scratch[:wildcard_encloser]
            zone = state.signer_zone
            proof = denial_result(state, state.denial, state.query[:qname], state.query[:qtype], parent: zone)
            case proof
            when :nxdomain, :nodata then secure(state)
            when :insecure_delegation then state.with(result: {state: :insecure, reason: :unsigned_delegation})
            # R-06: an Opt-Out span cannot prove a name absent (RFC 5155 §9.2).
            when :optout_insecure then state.with(result: {state: :insecure, reason: :opt_out})
            else bogus(state, :denial_unproven)
            end
          end

          def confirm_wildcard_proof(state)
            rrs = state.denial.flat_map(&:rrs)
            proven = Denial.proves_wildcard_expansion?(rrs, state.answer.owner, state.scratch[:wildcard_encloser],
              state.signer_zone, limits: state.limits)
            proven ? secure(state) : bogus(state, :wildcard_proof_missing)
          end

          # Pick NSEC vs NSEC3 and run the structural proof in Denial.
          def denial_result(state, denial_rrsets, qname, qtype, parent:)
            rrs = denial_rrsets.flat_map(&:rrs)
            nsec3 = rrs.select { |r| r.is_a?(Wire::DnssecRR::NSEC3) }
            nsec = rrs.select { |r| r.is_a?(Wire::DnssecRR::NSEC) }
            if !nsec3.empty?
              Denial.verify_nsec3_denial(nsec3, qname, qtype, parent, limits: state.limits)
            elsif !nsec.empty?
              Denial.verify_nsec_denial(nsec, qname, qtype, parent)
            end
          end

          def secure(state) = state.with(result: {state: :secure, reason: nil})

          def bogus(state, reason) = state.with(result: {state: :bogus, reason: reason})

          # === helpers =======================================================

          # The signatures over `rrset` whose key tag/algorithm match a key in
          # `dnskey_set` (so the verifier can actually try them), in order. With
          # none matching, the first RRSIG stands in so the verifier reports why.
          def rrsig_candidates(rrset, dnskey_set)
            return [] if rrset.nil?
            matching = rrset.rrsigs.select do |sig|
              (dnskey_set || []).any? { |k| k.algorithm == sig.algorithm && Wire::DnssecRR.key_tag(k) == sig.key_tag }
            end
            matching.empty? ? rrset.rrsigs.first(1) : matching
          end

          # Keep only the RRSIGs whose signer is the RRset's owner or an
          # ancestor of it (R-02).
          def own_signers(rrset)
            kept = rrset.rrsigs.select { |sig| Denial.ancestor_or_equal?(normalize(sig.signer_name), rrset.owner) }
            (kept.length == rrset.rrsigs.length) ? rrset : rrset.with(rrsigs: kept.freeze)
          end

          # Ordered zone boundaries from the trust anchor down to signer_zone.
          # v0 trust anchor is the root, so this is [".", each suffix of signer].
          def zone_boundaries(signer, _trust_anchors)
            labels = (signer == ".") ? [] : signer.delete_suffix(".").split(".")
            boundaries = ["."]
            (labels.length - 1).downto(0) do |i|
              boundaries << (labels[i..].join(".") + ".")
            end
            boundaries
          end

          def parent_zone(zone)
            return "." if zone == "."
            labels = zone.delete_suffix(".").split(".")
            (labels.length <= 1) ? "." : labels[1..].join(".") + "."
          end

          def normalize(name)
            return "." if name.nil? || name.empty? || name == "."
            name.end_with?(".") ? name : "#{name}."
          end

          def done_state(query, kind, trust_anchors, now, limits, dnssec_state, reason)
            State.new(
              query: query, kind: kind, answer: nil, denial: nil, signer_zone: nil,
              trust_anchors: trust_anchors, now: now, limits: limits, zones: [].freeze, zi: 0,
              phase: :done, current_keys: [].freeze, secure: false, scratch: {}.freeze,
              verify_count: 0, result: {state: dnssec_state, reason: reason}
            )
          end
        end
      end
    end
  end
end
