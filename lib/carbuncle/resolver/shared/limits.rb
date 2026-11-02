# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      Limits = Data.define(
        :max_depth,
        :max_cname_chain,
        :sidequery_budget,
        :max_out_of_bailiwick_target,
        :target_fetch_policy,
        :max_response_bytes_no_edns,
        :max_response_bytes_edns,
        :max_rrs_per_message,
        :negative_max_ttl,
        :positive_max_ttl,
        :dnssec_max_sig_verify,
        :dnssec_max_key_try,
        :nsec3_max_iterations,
        # Phase 6 spec B-8: RSA DNSKEYs with a longer modulus are unsupported.
        :dnssec_max_rsa_bits,
        :per_client_qps,
        :per_client_burst,
        :per_ns_inflight,
        :upstream_timeout_ms,
        :total_resolve_timeout_ms,
        # Inbound stream listeners: how long a connection may sit idle between
        # queries before we close it (RFC 7766 §6.2.3 / RFC 7858 §3.4).
        :tcp_listener_idle_timeout_ms,
        # How long the rest of a plain-TCP frame may take once its first byte
        # is in (Phase 6 spec C-1).
        :tcp_listener_read_timeout_ms,
        :dot_listener_idle_timeout_ms,
        :tcp_max_connections,
        # Phase 5 DoH (RFC 8484). Only the FiberEngine reads these (ADR-056).
        :doh_max_body_bytes,
        :doh_max_connections,
        :doh_idle_timeout_ms,
        # Phase 5 DoT (RFC 7858). All overridable via the `limits:` YAML block.
        :dot_handshake_timeout_ms,
        :dot_idle_timeout_ms,
        :dot_max_conns_per_upstream,
        :dot_listener_handshake_timeout_ms,
        :dot_max_concurrent_handshakes,
        :dot_max_connections,
        # Phase 5 ADoT (RFC 9539). Only the FiberEngine reads these.
        :adot_persistence_ms,
        :adot_damping_ms,
        :adot_probe_timeout_ms,
        :adot_connect_timeout_ms,
        :adot_idle_timeout_ms,
        :adot_max_conns_per_server,
        :adot_max_sessions,
        :adot_max_concurrent_probes,
        :adot_probe_queue_max,
        :adot_max_servers,
        # Phase 6 spec F-4: largest blocklist / allowlist file read.
        :policy_max_file_bytes
      )

      LIMITS_V0 = Limits.new(
        max_depth: 30,
        max_cname_chain: 11,
        sidequery_budget: 32,
        max_out_of_bailiwick_target: 12,
        target_fetch_policy: [3, 2, 1, 0, 0].freeze,
        max_response_bytes_no_edns: 512,
        max_response_bytes_edns: 4096,
        # Not read anywhere: client UDP responses are cut by bytes, not by RR
        # count (Phase 6 spec C-6 / ADR-071). Kept so existing configs load.
        max_rrs_per_message: 64,
        negative_max_ttl: 3600,
        positive_max_ttl: 86400,
        dnssec_max_sig_verify: 32,
        dnssec_max_key_try: 4,
        nsec3_max_iterations: 150,
        # A huge RSA key makes each verification expensive, and the FiberEngine
        # verifies on the reactor. Longer keys count as unsupported: the zone
        # goes insecure when no other key backs its DS (B-8 / ADR-067).
        dnssec_max_rsa_bits: 4096,
        per_client_qps: 200,
        per_client_burst: 400,
        per_ns_inflight: 4,
        upstream_timeout_ms: 1500,
        # Deep cross-zone CNAME chains to glueless out-of-bailiwick NS (e.g.
        # global.console.aws.amazon.com: 7 hops, ~70 upstream queries since each
        # hop re-walks from root without delegation caching) take ~8s under QMIN.
        # 5s cut them off before :done, so the answer was never cached and they
        # stayed permanently unresolvable. Raised to 15s as a stopgap until
        # delegation/NS caching lands (see .claude/plans/delegation-cache.md).
        total_resolve_timeout_ms: 15000,
        # Persistent inbound connections. A stream client may send any number of
        # queries down one connection; these bound how long we hold an idle one.
        # DoT gets the longer window because its setup cost is much higher and
        # RFC 7858 §3.4 treats a completed TLS handshake as both parties opting
        # in to keeping the connection open.
        tcp_listener_idle_timeout_ms: 10000,
        # Once a plain-TCP frame has started, the rest of it (and the reply's
        # write) must finish within this, so a client that sends one byte and
        # goes quiet cannot hold a tcp_max_connections slot. DoT bounds the
        # same thing with dot_listener_handshake_timeout_ms (ADR-049).
        tcp_listener_read_timeout_ms: 3000,
        dot_listener_idle_timeout_ms: 30000,
        # Concurrent connections per plain-TCP listener (ADR-053). Lower than
        # the DoT cap because 53/TCP is mostly UDP truncation fallback, so
        # connections are short-lived and few; the two together also have to fit
        # under the process fd limit alongside upstream sockets.
        tcp_max_connections: 256,
        # Phase 5 DoH. The body cap is the theoretical maximum size of a DNS
        # message; the connection cap matches plain TCP rather than DoT's 512
        # because one HTTP/2 connection carries many streams, so counting
        # connections bounds fds but not work.
        doh_max_body_bytes: 65535,
        doh_max_connections: 256,
        doh_idle_timeout_ms: 30000,
        # Phase 5 DoT (RFC 7858) defaults.
        dot_handshake_timeout_ms: 3000,         # upstream TLS handshake bound
        dot_idle_timeout_ms: 15000,             # pooled connection idle expiry (Fiber)
        dot_max_conns_per_upstream: 2,          # pool cap per (address, port)
        dot_listener_handshake_timeout_ms: 3000, # inbound handshake deadline
        dot_max_concurrent_handshakes: 64,      # in-progress inbound handshakes per listener
        dot_max_connections: 512,               # established inbound DoT conns per listener
        # Phase 5 ADoT (RFC 9539). persistence / damping / probe timeout are the
        # RFC's Table 1 suggestions. A foreground connection to a server we
        # already know speaks DoT holds up resolution, so it gets the Do53
        # budget instead of the probe's 4 s.
        adot_persistence_ms: 259_200_000,       # remember a success for 3 days
        adot_damping_ms: 86_400_000,            # remember a failure for 1 day
        adot_probe_timeout_ms: 4000,            # probe connect + handshake
        adot_connect_timeout_ms: 1500,          # foreground connect + handshake
        adot_idle_timeout_ms: 15000,            # pooled connection idle expiry
        adot_max_conns_per_server: 2,           # pool cap per authoritative address
        adot_max_sessions: 256,                 # ADoT connections open at once
        adot_max_concurrent_probes: 16,         # probes running at once
        adot_probe_queue_max: 256,              # probes waiting; overflow is dropped
        adot_max_servers: 10_000,               # per-server state entries (LRU)
        # A blocklist / allowlist file over this many bytes fails to load: at
        # startup the resolver does not start, on a reload the previous policy
        # stays (Phase 6 spec F-4). Large public lists are a few MiB.
        policy_max_file_bytes: 67_108_864       # 64 MiB
      ).freeze
    end
  end
end
