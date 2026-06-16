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
            :denial,          # Array<RRSet> (negative) — NSEC/NSEC3 proof RRsets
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
            :verify_count,    # emitted [:verify] effects (KeyTrap backstop)
            :result           # nil | {state:, reason:}
          )

          module_function

          # @param trust_anchors [TrustAnchor::Anchors]
          def start(query:, kind:, trust_anchors:, now:, answer: nil, denial: nil, limits: Shared::LIMITS_V0)
            rrsigs = (kind == :positive) ? answer.rrsigs : denial.flat_map(&:rrsigs)
            signer = rrsigs.first&.signer_name
            return done_state(query, kind, trust_anchors, now, limits, :insecure, :no_rrsig) if signer.nil?
            signer = normalize(signer)

            State.new(
              query: query, kind: kind, answer: answer, denial: denial,
              signer_zone: signer, trust_anchors: trust_anchors, now: now, limits: limits,
              zones: zone_boundaries(signer, trust_anchors).freeze, zi: 0,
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
            rrsig = pick_rrsig(rrset, dnskey_set)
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
            ds_set = ds_set_for(state, zone)
            matched = dnskeys.select { |k| ds_set.any? { |ds| Pure::DNSSEC.ds_matches?(ds, k) } }
            if ds_set.empty? && zone == "." && !state.trust_anchors.for(".")[:dnskeys].empty?
              # DNSKEY-form root anchor: trust the configured keys directly, but
              # still require the fetched apex RRset to be signed by one of them.
              matched = state.trust_anchors.for(".")[:dnskeys]
            end
            return state.with(result: {state: :bogus, reason: :dnskey_missing}) if matched.empty?
            state.with(phase: :verify_dnskey,
              scratch: state.scratch.merge(dnskey_rrset: fetch.rrset, ds_matched_keys: matched.freeze, established_keys: dnskeys.freeze))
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
          def apply_verify(state, result)
            state = state.with(verify_count: state.verify_count + 1)
            ok = (result.first == :secure)
            reason = result[1]
            case state.phase
            when :verify_ds
              return bogus(state, reason || :ds_bogus) unless ok
              # DS RRset authenticated; now fetch + validate the child DNSKEY.
              state.with(phase: :establish_dnskey)
            when :verify_dnskey
              return bogus(state, reason || :dnskey_bogus) unless ok
              advance_zone(state.with(current_keys: state.scratch[:established_keys]))
            when :verify_ds_denial
              return bogus(state, reason || :ds_denial_bogus) unless ok
              verify_more_or(state, :ds_denial) { confirm_insecure_delegation(state) }
            when :verify_answer
              ok ? secure(state) : bogus(state, reason || :answer_bogus)
            when :verify_denial
              return bogus(state, reason || :denial_bogus) unless ok
              verify_more_or(state, :denial) { confirm_denial(state) }
            else
              bogus(state, :internal_error)
            end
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
            if state.kind == :positive
              state.with(phase: :verify_answer)
            else
              first = state.denial.first
              state.with(phase: :verify_denial, scratch: state.scratch.merge(denial_remaining: state.denial.freeze, denial_rrset: first))
            end
          end

          def confirm_insecure_delegation(state)
            # The parent authenticated that no DS exists at this boundary. Verify
            # the proof structure (NODATA for the DS type) and mark insecure.
            zone = state.scratch[:insecure_from]
            proof = denial_result(state, state.scratch[:denial_all], zone, Wire::TYPE[:DS], parent: parent_zone(zone))
            if proof == :nodata || proof == :insecure_delegation
              # Insecure from here down: the final answer cannot be secure.
              state.with(result: {state: :insecure, reason: :unsigned_delegation})
            else
              bogus(state, :ds_denial_invalid)
            end
          end

          def confirm_denial(state)
            zone = state.signer_zone
            proof = denial_result(state, state.denial, state.query[:qname], state.query[:qtype], parent: zone)
            case proof
            when :nxdomain, :nodata then secure(state)
            when :insecure_delegation then state.with(result: {state: :insecure, reason: :unsigned_delegation})
            else bogus(state, :denial_unproven)
            end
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

          # The signature over `rrset` whose key tag/algorithm matches a key in
          # `dnskey_set` (so the verifier can actually try it).
          def pick_rrsig(rrset, dnskey_set)
            rrset.rrsigs.find do |sig|
              dnskey_set.any? { |k| k.algorithm == sig.algorithm && Wire::DnssecRR.key_tag(k) == sig.key_tag }
            end || rrset.rrsigs.first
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
