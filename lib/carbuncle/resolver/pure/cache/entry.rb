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
        #            Cache writes today always store `:indeterminate`; cache hits
        #            re-validate using the reconstructed message (cheap, CPU-only)
        #            and the engine sets the AD bit from that result. ADR-043
        #            calls out future caching of `:secure`/`:insecure` as an
        #            optimization.
        Entry = Data.define(
          :owner,
          :type,
          :rdata,
          :ttl,
          :inserted_at,
          :dnssec_state,
          :rrsig,
          :negative,
          :negative_soa
        )
      end
    end
  end
end
