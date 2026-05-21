# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Wire
        # Skeleton placeholder for Phase 4 DNSSEC RR types.
        # Phase 0 accepts DNSSEC RRs as RR::Unknown via Pure::Wire::Codec; this module
        # exists only to mark the boundary at which Phase 4 will introduce the typed RRs.
        module DnssecRR
          # Phase 4: DNSKEY, RRSIG, NSEC, NSEC3, DS
        end
      end
    end
  end
end
