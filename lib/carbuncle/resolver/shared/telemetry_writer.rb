# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Phase 2 spec §6.2 / Q21 — TelemetryWriter
      #
      # Pure helper functions for assembling the `queries_*` row Hash that
      # `TelemetryDB#insert_query` accepts. Called from the Listener Ractor
      # the moment after it pushes the response bytes onto the socket; the
      # Listener has both the originating Query (recv_at, client_addr,
      # qname/qtype) and the enriched ResolveReply (decision, cache,
      # dnssec_state, upstream, rcode) in scope.
      #
      # Stateless and Ractor-safe by construction: only frozen values and
      # arithmetic, no I/O. The actual SQLite insert happens on the main
      # thread inside the writer Thread (ADR-026).
      module TelemetryWriter
        module_function

        # Listener-side row builder. The Listener already has the raw
        # qname/qtype/client_addr/recv_at in scope and the enriched
        # ResolveReply from the Iterator; this method fuses them into the
        # Hash that TelemetryDB#insert_query expects.
        #
        # @param qname [String]
        # @param qtype [Integer]
        # @param client_addr [String, Array, nil] recvfrom return value
        # @param recv_at [Float] monotonic clock at recv
        # @param response_sent_at [Float] monotonic clock at the moment the
        #   response was handed to the kernel
        # @param reply [Carbuncle::Resolver::Engines::Ractor::Messages::ResolveReply]
        #   Must carry the Phase 2 extension fields (decision, cache,
        #   dnssec_state, upstream, rcode).
        # @param engine [String] which engine recorded this row ("ractor" /
        #   "fiber"). Required; each engine passes its `Engine::NAME`.
        # @return [Hash] keyed exactly as TelemetryDB#insert_query expects
        def build_query_row(qname:, qtype:, client_addr:, recv_at:, response_sent_at:, reply:, engine:)
          {
            ts: (Time.now.to_f * 1000).to_i,
            client: extract_client(client_addr),
            qname: qname,
            qtype: qtype,
            decision: reply.decision,
            upstream: reply.upstream,
            cache: reply.cache,
            latency_ms: (response_sent_at - recv_at) * 1000.0,
            dnssec_state: reply.dnssec_state,
            rcode: reply.rcode,
            engine: engine
          }
        end

        # Whether this row should be skipped under `logging.query_log = blocked_only`.
        # The Listener uses this gate before sending [:record_query, row] to the
        # TelemetryRactor. In `full` mode the gate always returns false (record all).
        # In `blocked_only` mode rows with `decision == "allow"` are dropped from
        # SQLite; the listener hands them to the per-hour skipped tally instead,
        # so stats_hourly still counts them (Phase 6 spec F-1, ADR-041).
        def skip_for_blocked_only?(row)
          row[:decision] == "allow"
        end

        # Listener's client_addr is the raw recvfrom return — could be a String
        # (IP only) or an Array (Addrinfo-style). Normalize to a plain IP String.
        # It is BINARY-encoded; TelemetryDB#insert_query rebadges it so it is
        # stored as TEXT, not a BLOB.
        def extract_client(client_addr)
          case client_addr
          when String then client_addr
          when Array then client_addr[3] || client_addr[2] || client_addr.to_s
          else client_addr.to_s
          end
        end
      end
    end
  end
end
