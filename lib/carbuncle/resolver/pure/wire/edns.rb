# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Wire
        Edns = Data.define(
          :udp_size,
          :extended_rcode,
          :version,
          :do_flag,
          :options
        )

        EdnsOption = Data.define(:code, :data)

        EDNS_OPTION_CODES = {
          cookie: 10,
          extended_dns_error: 15
        }.freeze
      end
    end
  end
end
