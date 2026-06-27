# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Phase 5 DoT (ADR-044/046). Engine-agnostic forwarding orchestration: try
      # the configured upstreams in order and return the first usable response.
      #
      # Stateless by design — every query starts at forwarders[0] (no health
      # memory / circuit breaker / load balancing). Fail-over fires ONLY on a
      # transport failure: connect refused, TLS handshake/verify failure, timeout,
      # or a malformed/mismatched response (send_recv returned nil, or the bytes
      # fail Forwarding.parse_response). An upstream that *answers* — including
      # SERVFAIL / REFUSED / NXDOMAIN / NODATA — is a valid DNS response and is
      # returned as-is (no fail-over). When every forwarder fails the caller gets
      # nil and must SERVFAIL; there is no cleartext fallback.
      #
      # The per-engine TLS transport is injected as `send_recv`:
      #   send_recv.(forwarder, packet) -> String (response bytes) | nil
      # It owns connection handling (fresh per query on Ractor, pooled on Fiber),
      # the TLS handshake + peer verification, and the 2-byte length framing.
      module ForwarderPool
        module_function

        # @param forwarders [Array<Config::Forwarder>] ordered upstreams
        # @param client_query [Wire::Message]
        # @param dnssec [Boolean] local validation enabled (DO=1/CD=1 upstream)
        # @param send_recv [#call] (forwarder, packet) -> bytes | nil
        # @return [Array(Wire::Message, Config::Forwarder), nil]
        #   the validated upstream response + the forwarder that served it, or nil
        def resolve(forwarders:, client_query:, dnssec:, send_recv:)
          packet, txid = Pure::Forwarding.build_query(client_query, dnssec: dnssec)
          forwarders.each do |fwd|
            bytes = send_recv.call(fwd, packet)
            next if bytes.nil?
            msg = Pure::Forwarding.parse_response(bytes, txid, client_query)
            next if msg.nil?
            return [msg, fwd]
          end
          nil
        end
      end
    end
  end
end
