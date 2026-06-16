# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # Extended DNS Errors (RFC 8914) for DNSSEC failures. Only the DNSSEC
        # INFO-CODEs are emitted (design doc / ADR-039): 6 DNSSEC Bogus is the
        # default, with 7/8/9/10 used when the precise cause is known. The option
        # rides in EDNS as code 15, DATA = INFO-CODE (2 octets) | EXTRA-TEXT.
        module EDE
          OPTION_CODE = Wire::EDNS_OPTION_CODES[:extended_dns_error] # 15

          # RFC 8914 §4 INFO-CODE registry (DNSSEC subset).
          DNSSEC_BOGUS = 6
          SIGNATURE_EXPIRED = 7
          SIGNATURE_NOT_YET_VALID = 8
          DNSKEY_MISSING = 9
          RRSIGS_MISSING = 10

          # Map a Chain/Validator bogus reason symbol to an EDE INFO-CODE.
          REASON_CODES = {
            signature_expired: SIGNATURE_EXPIRED,
            signature_not_yet_valid: SIGNATURE_NOT_YET_VALID,
            no_matching_key: DNSKEY_MISSING,
            dnskey_missing: DNSKEY_MISSING,
            rrsigs_missing: RRSIGS_MISSING
          }.freeze

          module_function

          # @param reason [Symbol]
          # @return [Integer] EDE INFO-CODE (defaults to 6 DNSSEC Bogus)
          def code_for(reason)
            REASON_CODES.fetch(reason, DNSSEC_BOGUS)
          end

          # Build the EDNS option carrying an EDE INFO-CODE for a bogus reason.
          # @return [Wire::EdnsOption]
          def option_for(reason, extra_text: "")
            option(code_for(reason), extra_text: extra_text)
          end

          # @param info_code [Integer]
          # @return [Wire::EdnsOption]
          def option(info_code, extra_text: "")
            data = ([info_code].pack("n") + extra_text.to_s.b).b.freeze
            Wire::EdnsOption.new(code: OPTION_CODE, data: data)
          end

          # Parse an EDE option's data field.
          # @return [[Integer, String]] info_code and extra text, or nil if not EDE
          def parse(edns_option)
            return nil unless edns_option.code == OPTION_CODE
            data = edns_option.data
            return [nil, ""] if data.bytesize < 2
            info_code = data.byteslice(0, 2).unpack1("n")
            extra = data.byteslice(2, data.bytesize - 2) || ""
            [info_code, extra.dup.force_encoding(Encoding::UTF_8)]
          end
        end
      end
    end
  end
end
