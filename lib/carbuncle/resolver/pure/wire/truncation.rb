# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Wire
        # Phase 6 spec C-6 (R-21) / ADR-071: fit a client-bound UDP response into
        # what the client can take. The limit is the client's advertised EDNS
        # buffer (RFC 6891 §6.2.5: a value below 512 counts as 512), capped by
        # limits.max_response_bytes_edns; without EDNS it is
        # limits.max_response_bytes_no_edns (512, RFC 1035 §4.2.1).
        #
        # A response over the limit keeps only its header, question and OPT, with
        # TC=1, so the client retries over TCP (RFC 2181 §9, RFC 7766 §5). No
        # section is cut part-way: a half RRset is worse than none, and this is
        # what Unbound does too.
        #
        # @param bytes [String] the encoded response
        # @param query [Wire::Message] the client's query
        # @param limits [Shared::Limits]
        # @return [String] `bytes` itself when it fits, else the truncated response
        def self.fit_udp(bytes, query, limits)
          return bytes if bytes.bytesize <= udp_limit(query, limits)
          msg = decode(bytes)
          header = msg.header.with(tc: 1, an_count: 0, ns_count: 0, ar_count: msg.edns ? 1 : 0)
          encode(msg.with(header: header, answers: [].freeze, authority: [].freeze, additional: [].freeze))
        rescue DecodeError
          bytes
        end

        def self.udp_limit(query, limits)
          edns = query&.edns
          return limits.max_response_bytes_no_edns if edns.nil?
          # Never below 512, even if a config sets max_response_bytes_edns lower.
          edns.udp_size.clamp(512, [limits.max_response_bytes_edns, 512].max)
        end
      end
    end
  end
end
