# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Cache
        Key = Data.define(:name_lc, :qtype, :qclass)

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
