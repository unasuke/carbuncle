# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Cache
        Key = Data.define(:name_lc, :qtype, :qclass)

        # Cache entry for one resolved (owner, type) tuple.
        #
        # `rdata`  — typed answer RRs (positive entries) or `[]` (negative).
        # `rrsig`  — nil or Array of DNSSEC auxiliary records the 2nd-pass
        #            validator needs on a cache hit (ADR-043):
        #              * positive entries: `Array<Wire::DnssecRR::RRSIG>`
        #                covering the answer
        #              * negative entries: a mix of
        #                `Wire::DnssecRR::{NSEC, NSEC3, RRSIG}` proving the
        #                denial (alongside `negative_soa`)
        #            Despite the field name, this slot is NOT limited to RRSIG;
        #            renaming is deferred to keep the migration small.
        # `dnssec_state` — `:secure`/`:insecure`/`:bogus`/`:indeterminate`.
        #            Answers are written after the 2nd pass with its verdict
        #            (ADR-069); a hit on `:secure`/`:insecure` is trusted as is,
        #            a hit on `:indeterminate` (DS/DNSKEY fetches, CD=1, DNSSEC
        #            off) is validated and the verdict written back.
        # `rank` (Phase 6 spec B-6, ADR-070): :answer for the answer to a
        # question; :glue for an NS address learned from a referral's
        # additional section or a sidequery. Glue is unvalidated and ranks below
        # authoritative data (RFC 2181 §5.4.1): only NS-address lookups use it,
        # and it never replaces a live :answer.
        Entry = Data.define(
          :owner,
          :type,
          :rdata,
          :ttl,
          :inserted_at,
          :dnssec_state,
          :rrsig,
          :negative,
          :negative_soa,
          :rank
        ) do
          def initialize(owner:, type:, rdata:, ttl:, inserted_at:, dnssec_state:, rrsig:, negative:, negative_soa:, rank: :answer)
            super
          end

          def glue? = rank == :glue
        end
      end
    end
  end
end
