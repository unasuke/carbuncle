# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Wire
        # Wire::TYPE integer for a parsed RR struct, regardless of whether the RR
        # lives in `RR::*` (plain types: A, AAAA, NS, CNAME, SOA, PTR, MX, TXT,
        # SRV, Unknown) or `DnssecRR::*` (DNSKEY, DS, RRSIG, NSEC, NSEC3). Returns
        # `RR::Unknown#type` for opaque records and `0` for anything else
        # (defensive — every wire-decodable RR should map here).
        #
        # **Single source of truth.** Every consumer that maps a parsed RR back to
        # its wire type code must delegate here (Pure::Iterative.rr_type,
        # Shared::DnssecValidation.rr_type, the test stub authoritative). Keeping
        # this list distributed has previously caused cascade bugs (ADR-043) where
        # forgetting DnssecRR cases silently dropped RRSIG/NSEC/DS/DNSKEY from
        # resolution and validation. Add new record types HERE FIRST, then keep
        # call sites as thin delegates.

        module_function

        def rr_type(rr)
          case rr
          when RR::A then TYPE[:A]
          when RR::AAAA then TYPE[:AAAA]
          when RR::NS then TYPE[:NS]
          when RR::CNAME then TYPE[:CNAME]
          when RR::SOA then TYPE[:SOA]
          when RR::PTR then TYPE[:PTR]
          when RR::MX then TYPE[:MX]
          when RR::TXT then TYPE[:TXT]
          when RR::SRV then TYPE[:SRV]
          when DnssecRR::DNSKEY then TYPE[:DNSKEY]
          when DnssecRR::DS then TYPE[:DS]
          when DnssecRR::RRSIG then TYPE[:RRSIG]
          when DnssecRR::NSEC then TYPE[:NSEC]
          when DnssecRR::NSEC3 then TYPE[:NSEC3]
          when RR::Unknown then rr.type
          else 0
          end
        end
      end
    end
  end
end
