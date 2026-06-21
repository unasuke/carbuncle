# frozen_string_literal: true

require "carbuncle"
require "stub_authoritative"
require "ipaddr"
require "stringio"
require "socket"
require "securerandom"

# Shared E2E harness used by both the sync-driver E2E and the resolve CLI tests.
#
# `SmartDriver` is a `SyncDriver` subclass that, before forwarding a `:query_ns`
# effect, looks up the candidate NS by name to find the right ephemeral stub port
# (the single external IP 127.0.0.1 is not enough to route to the right stub).
# `build_stub` builds the authoritative tree (root → com/net → example.com/
# example.net) and `build_driver` wires a SmartDriver to the stub's ports without
# binding a socket, so callers can either `start` it (E2E) or call `resolve`
# directly (resolve CLI tests).
module SmartDriverHarness
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  R = Carbuncle::Resolver::Reference
  S = Carbuncle::Resolver::Shared

  EXAMPLE_IP = "192.0.2.10"
  CNAME_TARGET_IP = "192.0.2.20"
  SUB_IP = "192.0.2.30"
  CROSS_ZONE_IP = "192.0.2.77"
  SIDEQUERY_IP = "192.0.2.88"

  module_function

  def build_stub(truncate_udp: false)
    soa_root = W::RR::SOA.new(
      name: ".", ttl: 3600, mname: "a.root-servers.test.", rname: "admin.root.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    soa_com = W::RR::SOA.new(
      name: "com.", ttl: 3600, mname: "a.gtld-servers.test.", rname: "admin.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    soa_example = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    soa_net = W::RR::SOA.new(
      name: "net.", ttl: 3600, mname: "ns1.net.", rname: "admin.net.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    soa_example_net = W::RR::SOA.new(
      name: "example.net.", ttl: 3600, mname: "ns.example.net.", rname: "admin.example.net.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )

    # NS names are placed inside the zone they delegate to so glue is bailiwick-valid
    # ("a.gtld-servers.test." would be out-of-bailiwick of com. and the resolver would
    # discard the glue per Unbound's harden-glue semantics).
    root = StubAuthoritative::Zone.new(
      name: ".", records: [], soa: soa_root,
      referrals: {
        "com." => {ns: ["ns1.com."], glue: [{name: "ns1.com.", addr: "127.0.0.1"}]},
        "net." => {ns: ["ns1.net."], glue: [{name: "ns1.net.", addr: "127.0.0.1"}]}
      }
    )
    com = StubAuthoritative::Zone.new(
      name: "com.", records: [], soa: soa_com,
      referrals: {"example.com." => {ns: ["ns.example.com."], glue: [{name: "ns.example.com.", addr: "127.0.0.1"}]}}
    )
    example_records = [
      W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new(EXAMPLE_IP).freeze),
      W::RR::CNAME.new(name: "cname.example.com.", ttl: 60, target: "example.com."),
      # Cross-zone CNAME: target lives in a different TLD (example.net.), so the
      # resolver must restart from root to resolve it (regression for www.youtube.com).
      W::RR::CNAME.new(name: "extcname.example.com.", ttl: 60, target: "target.example.net."),
      W::RR::A.new(name: "allow.example.com.", ttl: 60, addr: IPAddr.new("198.51.100.7").freeze),
      W::RR::A.new(name: "blocked.example.com.", ttl: 60, addr: IPAddr.new("198.51.100.8").freeze),
      W::RR::A.new(name: "sub.example.com.", ttl: 60, addr: IPAddr.new(SUB_IP).freeze)
    ]
    example = StubAuthoritative::Zone.new(
      name: "example.com.", records: example_records, soa: soa_example,
      # Glueless out-of-bailiwick delegation: sq.example.com. is delegated to a
      # nameserver in example.net. with no glue, so the resolver must sidequery
      # that NS's address (regression for app.example.com → ns.cloudflare.com).
      referrals: {"sq.example.com." => {ns: ["ns.example.net."], glue: []}}
    )
    net = StubAuthoritative::Zone.new(
      name: "net.", records: [], soa: soa_net,
      referrals: {"example.net." => {ns: ["ns.example.net."], glue: [{name: "ns.example.net.", addr: "127.0.0.1"}]}}
    )
    example_net = StubAuthoritative::Zone.new(
      name: "example.net.",
      records: [
        W::RR::A.new(name: "target.example.net.", ttl: 60, addr: IPAddr.new(CROSS_ZONE_IP).freeze),
        # ns.example.net. resolves here (the sidequery target), and this server is
        # also the delegated authority for sq.example.com.
        W::RR::A.new(name: "ns.example.net.", ttl: 60, addr: IPAddr.new("127.0.0.1").freeze),
        W::RR::A.new(name: "sq.example.com.", ttl: 60, addr: IPAddr.new(SIDEQUERY_IP).freeze)
      ],
      soa: soa_example_net, referrals: {}
    )

    StubAuthoritative.new(zones: [root, com, example, net, example_net], truncate_udp: truncate_udp)
  end

  # Build (but do not start) a SmartDriver wired to the stub's ephemeral ports.
  # Callers either `start` it (E2E) or call `resolve` directly (resolve CLI).
  def build_driver(stub:, policy: nil, cache: nil, logger: nil)
    root_port = stub.ports["."][:udp]
    tld_port = stub.ports["com."][:udp]
    auth_port = stub.ports["example.com."][:udp]
    net_port = stub.ports["net."][:udp]
    example_net_port = stub.ports["example.net."][:udp]

    root_hints = [
      Carbuncle::Resolver::Pure::Iterative::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, root_port),
        ttl: 3600, zone_cut: "."
      )
    ]

    SmartDriver.new(
      listen: "127.0.0.1:0",
      root_hints: root_hints,
      limits: S::LIMITS_V0,
      policy_snapshot: policy || P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      cache: cache || C::LRU.new(capacity: 100),
      logger: logger || S::JsonLogger.new(io: StringIO.new, level: :warn),
      stub: stub,
      tld_port: tld_port,
      auth_port: auth_port,
      root_port: root_port,
      net_port: net_port,
      example_net_port: example_net_port,
      # TCP ports for the upstream TCP-fallback path (ADR-042).
      root_tcp_port: stub.ports["."][:tcp],
      tld_tcp_port: stub.ports["com."][:tcp],
      auth_tcp_port: stub.ports["example.com."][:tcp],
      net_tcp_port: stub.ports["net."][:tcp],
      example_net_tcp_port: stub.ports["example.net."][:tcp]
    )
  end

  # A SyncDriver subclass that routes :query_ns effects to the right ephemeral
  # stub port by candidate NS name.
  class SmartDriver < R::SyncDriver
    def initialize(stub:, root_port:, tld_port:, auth_port:, net_port:, example_net_port:,
      root_tcp_port: nil, tld_tcp_port: nil, auth_tcp_port: nil, net_tcp_port: nil,
      example_net_tcp_port: nil, **kwargs)
      super(**kwargs)
      @stub = stub
      @port_for_ns = {
        "a.root-servers.test." => root_port,
        "ns1.com." => tld_port,
        "ns.example.com." => auth_port,
        "ns1.net." => net_port,
        "ns.example.net." => example_net_port
      }
      @tcp_port_for_ns = {
        "a.root-servers.test." => root_tcp_port,
        "ns1.com." => tld_tcp_port,
        "ns.example.com." => auth_tcp_port,
        "ns1.net." => net_tcp_port,
        "ns.example.net." => example_net_tcp_port
      }
      @upstream_count = 0
    end

    # Number of upstream (network) queries issued; used by the delegation-cache
    # E2E to assert that a warm cache reduces the query count.
    attr_reader :upstream_count

    private

    def run_state_machine(state)
      deadline = monotonic + (@limits.total_resolve_timeout_ms / 1000.0)
      loop do
        if monotonic > deadline
          return Carbuncle::Resolver::Pure::Iterative.fail_response(state, :servfail)
        end
        action = Carbuncle::Resolver::Pure::Iterative.next_action(state)
        case action.first
        when :cache_lookup
          entry = @cache.get(action[1], now: monotonic)
          state = Carbuncle::Resolver::Pure::Iterative.apply_cache_hit(state, entry, monotonic)
        when :delegation_lookup
          deleg = Carbuncle::Resolver::Pure::Cache.closest_delegation(
            @cache, qname: action[1], qclass: Carbuncle::Resolver::Pure::Wire::CLASS_IN, now: monotonic
          )
          state = Carbuncle::Resolver::Pure::Iterative.apply_delegation(state, deleg)
        when :cache_put
          send :cache_ns_rrset, action[1], action[2]
          state = Carbuncle::Resolver::Pure::Iterative.apply_cache_put_done(state)
        when :now
          state = Carbuncle::Resolver::Pure::Iterative.apply_clock(state, monotonic)
        when :random_bytes
          state = Carbuncle::Resolver::Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(action[1]))
        when :query_ns
          addr = action[1]
          packet = action[2]
          transport = action[3] || :udp
          # Discover NS name for this addr from state.current_ns_candidates
          candidate = state.current_ns_candidates.find { |c| c.addr == addr }
          ns_name = candidate&.name
          bytes = if transport == :tcp
            tcp_port = @tcp_port_for_ns[ns_name] || (addr.respond_to?(:port) ? addr.port : 53)
            tcp_send_recv_to(addr, tcp_port, packet, @limits.upstream_timeout_ms)
          else
            port = @port_for_ns[ns_name] || (addr.respond_to?(:port) ? addr.port : 53)
            udp_send_recv_to(addr, port, packet, @limits.upstream_timeout_ms)
          end
          state = Carbuncle::Resolver::Pure::Iterative.apply_response(state, bytes, addr)
        when :done
          send :cache_put_from, state, action[1]
          return action[1]
        when :fail
          return Carbuncle::Resolver::Pure::Iterative.fail_response(state, action[1])
        end
      end
    end

    def udp_send_recv_to(addr, port, packet, timeout_ms)
      @upstream_count += 1
      ip = addr.respond_to?(:ip) ? addr.ip : addr
      sock = UDPSocket.new(ip.ipv6? ? Socket::AF_INET6 : Socket::AF_INET)
      begin
        sock.send(packet, 0, ip.to_s, port)
        ready, = IO.select([sock], nil, nil, timeout_ms / 1000.0)
        return nil unless ready
        data, = sock.recvfrom(4096)
        data
      rescue
        nil
      ensure
        begin
          sock.close
        rescue
          nil
        end
      end
    end

    # Upstream TCP fallback to the stub's per-zone TCP port (mirrors the real
    # drivers' tcp_send_recv: 2-byte length framing, length prefix stripped).
    def tcp_send_recv_to(addr, port, packet, timeout_ms)
      @upstream_count += 1
      ip = addr.respond_to?(:ip) ? addr.ip : addr
      sock = TCPSocket.new(ip.to_s, port)
      sock.write([packet.bytesize].pack("n") + packet)
      len_bytes = sock.read(2)
      return nil if len_bytes.nil? || len_bytes.bytesize < 2
      sock.read(len_bytes.unpack1("n"))
    rescue
      nil
    ensure
      begin
        sock&.close
      rescue
        nil
      end
    end
  end
end
