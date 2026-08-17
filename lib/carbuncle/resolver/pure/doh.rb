# frozen_string_literal: true

require "base64"

module Carbuncle
  module Resolver
    module Pure
      # Phase 5 DoH (RFC 8484) — the HTTP <-> DNS wire translation, with no HTTP
      # library in sight. Everything here is a pure function over plain Ruby
      # values so the protocol rules can be tested without standing up a TLS
      # server: the engine side is left with plumbing only.
      module Doh
        MEDIA_TYPE = "application/dns-message"

        module_function

        # base64url with no padding (RFC 8484 §6). The alphabet check is what
        # rejects padding, whitespace, newlines and standard-base64 `+` / `/` —
        # RFC 4648 §5 is explicit that the URL-safe alphabet is a different one,
        # and a `dns` value using it is malformed rather than something to fix
        # up. Nothing is stripped for the same reason.
        #
        # @return [String, nil] nil when the value is not a valid unpadded
        #   base64url string
        def decode_dns_param(value)
          return nil unless value.is_a?(String)
          return nil unless /\A[A-Za-z0-9_-]+\z/.match?(value)
          Base64.urlsafe_decode64(value)
        rescue ArgumentError
          # Length % 4 == 1 has no valid decoding.
          nil
        end

        # Smallest TTL across the answer and authority sections (RFC 8484 §5.1).
        # `additional` is skipped deliberately: it carries glue and the EDNS OPT
        # pseudo-RR, neither of which describes how long the answer is good for.
        #
        # @param response [Pure::Wire::Message]
        # @return [Integer] 0 means the caller should emit no-store
        def max_age(response)
          rrs = Array(response.answers) + Array(response.authority)
          ttls = rrs.filter_map { |rr| rr.ttl if rr.respond_to?(:ttl) }
          return 0 if ttls.empty?
          min = ttls.min
          (min < 0) ? 0 : min
        end

        # type/subtype of a Content-Type, lowercased, parameters dropped:
        # `application/dns-message; charset=utf-8` -> `application/dns-message`.
        #
        # @return [String, nil]
        def normalize_media_type(content_type)
          return nil unless content_type.is_a?(String)
          base = content_type.split(";", 2).first.to_s.strip.downcase
          base.empty? ? nil : base
        end

        # HTTP-level validation, in the fixed order of spec §6.9 — the order is
        # part of the contract, not an implementation detail: a request to the
        # wrong path is a 404 whatever else is wrong with it, so a huge body
        # aimed at a typo'd path never gets read.
        #
        # `query_pairs` is [[name, value], ...] in order of appearance. GET
        # accepts exactly one pair named "dns" and nothing else; POST ignores
        # the query string entirely (the body is the only input).
        # `Accept` is not consulted — RFC 8484 §4.1.1 only SHOULDs it, and
        # rejecting on it breaks clients that omit it.
        #
        # @return [Symbol] :ok | :bad_request | :not_found | :method_not_allowed
        #   | :unsupported_media_type | :payload_too_large
        def classify(method:, path:, expected_path:, content_type:, body_size:, query_pairs:, max_body_bytes:)
          return :not_found unless path == expected_path

          verb = method.to_s.upcase
          return :method_not_allowed unless verb == "GET" || verb == "POST"

          if verb == "POST"
            return :unsupported_media_type unless normalize_media_type(content_type) == MEDIA_TYPE
            size = body_size.to_i
            return :payload_too_large if size > max_body_bytes
            return :bad_request if size.zero?
            return :ok
          end

          pairs = Array(query_pairs)
          single_dns = pairs.length == 1 && pairs[0][0] == "dns"
          decoded = single_dns ? decode_dns_param(pairs[0][1]) : nil
          return :payload_too_large if decoded && decoded.bytesize > max_body_bytes
          return :bad_request unless decoded
          :ok
        end
      end
    end
  end
end
