# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Frozen Data.define schema for inter-Ractor messaging. All payloads
        # must be shareable (frozen Strings, frozen IPAddr instances, etc.) so
        # they survive Ractor.send without copying.
        #
        # design doc §7.10 + Phase 1 spec §7.
        module Messages
          # Listener-internal value object (we keep its data inline instead of
          # constructing a Query first, since the Phase 1 Q2 decision routes
          # request -> single reply on a serial Listener Ractor).
          Query = Data.define(
            :txid,
            :qname,
            :qtype,
            :qclass,
            :flags,
            :edns_opts,
            :client_addr,
            :transport,
            :recv_at,
            :listener_id,
            :correlation_id
          )

          # Listener -> Iterator: please resolve this query.
          ResolveRequest = Data.define(
            :query,
            :listener_id,
            :correlation_id
          )

          # Iterator -> Listener: here is the response bytes ready to be
          # written back to the client.
          #
          # Phase 2 spec §6.2 / Q21: extended with decision / cache /
          # dnssec_state / upstream / rcode so the Listener can build the
          # telemetry row (TelemetryWriter.build_query_row) without having to
          # re-decode response_bytes. All Phase 2 fields default to nil — Phase 1
          # callers that only set the original three fields stay backwards-
          # compatible (the row builder treats nils as "field unknown").
          ResolveReply = Data.define(
            :listener_id,
            :correlation_id,
            :response_bytes,
            :decision,
            :cache,
            :dnssec_state,
            :upstream,
            :rcode
          )

          # Iterator -> Validator: validate this RRset (Phase 4 use, skeleton
          # in Phase 1).
          ValidateRequest = Data.define(
            :rrset,
            :rrsig,
            :dnskey_chain,
            :requester_id
          )

          # Telemetry event payload (broadcast from any Ractor).
          TelemetryEvent = Data.define(:event)

          # Control Plane -> Engine: trigger a policy reload.
          PolicyReload = Data.define(:reason) # "config_set" | "periodic" | "manual"

          # Control Plane -> Engine: trigger a cache flush.
          CacheFlush = Data.define(:reason)
        end
      end
    end
  end
end
