# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # RFC-standard CD/AD/SERVFAIL decisions for the client-facing response
        # (design doc / ADR-040). Pure helpers consumed by each engine's driver
        # when it turns a Chain dnssec_state into the response bits.
        module Response
          module_function

          # CD=1 means the client wants validation skipped (passthrough); the
          # driver should not run the Chain and marks the answer indeterminate.
          def cd_passthrough?(client_query)
            client_query.header.cd == 1
          end

          # bogus fails closed for EVERYONE — even non-DO clients are protected
          # (RFC 4035 §5.5; design doc §9.3.6). The driver returns SERVFAIL.
          def fail_closed?(dnssec_state)
            dnssec_state == :bogus
          end

          # AD is set only when the data is secure AND the client signalled it
          # understands DNSSEC (DO=1 or AD=1 in the query) — RFC 6840 §5.7.
          def ad_bit?(dnssec_state, client_query)
            return false unless dnssec_state == :secure
            do_flag = client_query.edns&.do_flag ? true : false
            do_flag || client_query.header.ad == 1
          end

          # Convenience: the AD header value (0/1) for response_skeleton.
          def ad_value(dnssec_state, client_query)
            ad_bit?(dnssec_state, client_query) ? 1 : 0
          end
        end
      end
    end
  end
end
