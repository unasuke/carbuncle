# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "tempfile"

class TestSyncDriverE2E < Minitest::Test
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

  def setup
    @stub = build_stub
    @stub.start
    @driver_port = nil
    @driver_thread = nil
    @driver = nil
  end

  def teardown
    @driver&.stop
    @driver_thread&.join(2)
    @stub.stop
  end

  def test_a_record_resolves
    start_driver
    response = ask("example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert_equal EXAMPLE_IP, response.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
  end

  def test_nxdomain
    start_driver
    response = ask("nonexistent.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:nxdomain], response.header.rcode
  end

  def test_cname_chain
    start_driver
    response = ask("cname.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:noerror], response.header.rcode
  end

  def test_cross_zone_cname_resolves
    start_driver
    response = ask("extcname.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:noerror], response.header.rcode
    # Answer carries the CNAME chain plus the address resolved from the other TLD.
    assert response.answers.any? { |rr| rr.is_a?(W::RR::CNAME) && rr.target == "target.example.net." },
      "expected the CNAME RR in the answer"
    a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
    refute_nil a, "expected an A record resolved cross-zone"
    assert_equal CROSS_ZONE_IP, a.addr.to_s
  end

  def test_glueless_out_of_bailiwick_delegation_resolves_via_sidequery
    start_driver
    response = ask("sq.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:noerror], response.header.rcode
    a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
    refute_nil a, "expected sq.example.com. to resolve after a sidequery for ns.example.net."
    assert_equal SIDEQUERY_IP, a.addr.to_s
  end

  def test_blocked_returns_nxdomain
    start_driver
    response = ask("blocked.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:nxdomain], response.header.rcode
    assert_empty response.answers
  end

  def test_allow_overrides_block
    start_driver
    response = ask("allow.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:noerror], response.header.rcode
  end

  def test_tcp_transport
    start_driver
    response = ask("example.com.", W::TYPE[:A], transport: :tcp)
    assert_equal W::RCODE[:noerror], response.header.rcode
  end

  def test_three_level_delegation_resolves
    start_driver
    response = ask("sub.example.com.", W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert_equal SUB_IP, response.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
  end

  def test_multi_question_returns_formerr
    start_driver
    response = ask_multi(W::TYPE[:A], transport: :udp)
    assert_equal W::RCODE[:formerr], response.header.rcode
  end

  private

  def build_stub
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

    StubAuthoritative.new(zones: [root, com, example, net, example_net])
  end

  def start_driver
    root_port = @stub.ports["."][:udp]
    tld_port = @stub.ports["com."][:udp]
    auth_port = @stub.ports["example.com."][:udp]
    net_port = @stub.ports["net."][:udp]
    example_net_port = @stub.ports["example.net."][:udp]

    root_hints = [
      Carbuncle::Resolver::Pure::Iterative::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, root_port),
        ttl: 3600, zone_cut: "."
      )
    ]

    fixtures = File.expand_path("../support/fixtures", __dir__)
    policy = P.load(
      sources: [{type: :plain, path: "#{fixtures}/blocklist.txt"}],
      allowlist: {path: "#{fixtures}/allowlist.txt"},
      block_mode: :nxdomain
    )
    logger = S::JsonLogger.new(io: StringIO.new, level: :warn)
    cache = C::LRU.new(capacity: 100)
    # Port map: glue resolves to 127.0.0.1, but the stub TLD/auth listen on
    # ephemeral ports. The single address+port can change per query target,
    # but in this fixture we route all upstream traffic by NS name pattern.
    # Simpler: route every 127.0.0.1 query through whichever stub matches.
    # We emulate this by giving the driver a port_map keyed by "address",
    # then routing dynamically inside the driver based on the request qname.
    # Since the spec only has one external IP (127.0.0.1), the port map alone
    # is not enough — we need to inject a smarter strategy: write a custom
    # resolver below that intercepts query_ns rather than relying on the
    # driver's static map.
    @driver = SmartDriver.new(
      listen: "127.0.0.1:0",
      root_hints: root_hints,
      limits: S::LIMITS_V0,
      policy_snapshot: policy,
      cache: cache,
      logger: logger,
      stub: @stub,
      tld_port: tld_port,
      auth_port: auth_port,
      root_port: root_port,
      net_port: net_port,
      example_net_port: example_net_port
    )
    @driver_thread = Thread.new { @driver.start }
    100.times do
      break if @driver.listen_port && @driver.listen_port != 0
      sleep 0.01
    end
    sleep 0.05
    @driver_port = @driver.listen_port
  end

  # A subclass that, before forwarding a `:query_ns` effect, looks up the
  # candidate NS by name to find the right ephemeral port. The Pure
  # Iterative layer carries the NSCandidate name in state — we use that.
  class SmartDriver < R::SyncDriver
    def initialize(stub:, root_port:, tld_port:, auth_port:, net_port:, example_net_port:, **kwargs)
      super(**kwargs)
      @stub = stub
      @port_for_ns = {
        "a.root-servers.test." => root_port,
        "ns1.com." => tld_port,
        "ns.example.com." => auth_port,
        "ns1.net." => net_port,
        "ns.example.net." => example_net_port
      }
    end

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
          state = Carbuncle::Resolver::Pure::Iterative.apply_cache_hit(state, entry)
        when :now
          state = Carbuncle::Resolver::Pure::Iterative.apply_clock(state, monotonic)
        when :random_bytes
          state = Carbuncle::Resolver::Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(action[1]))
        when :query_ns
          addr = action[1]
          packet = action[2]
          # Discover NS name for this addr from state.current_ns_candidates
          candidate = state.current_ns_candidates.find { |c| c.addr == addr }
          ns_name = candidate&.name
          port = @port_for_ns[ns_name] || (addr.respond_to?(:port) ? addr.port : 53)
          bytes = udp_send_recv_to(addr, port, packet, @limits.upstream_timeout_ms)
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
  end

  def ask(qname, qtype, transport:)
    query = WireBuilder.query(qname: qname, qtype: qtype, id: rand(0..0xFFFF))
    case transport
    when :udp then ask_udp(W.encode(query))
    when :tcp then ask_tcp(W.encode(query))
    end
  end

  def ask_multi(qtype, transport:)
    questions = [
      W::Question.new(qname: "a.example.com.", qtype: qtype, qclass: W::CLASS_IN),
      W::Question.new(qname: "b.example.com.", qtype: qtype, qclass: W::CLASS_IN)
    ]
    msg = W::Message.new(
      header: W::Header.new(
        id: rand(0..0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 2, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: questions.freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    ask_udp(W.encode(msg))
  end

  def ask_udp(packet)
    sock = UDPSocket.new
    sock.send(packet, 0, "127.0.0.1", @driver_port)
    ready, = IO.select([sock], nil, nil, 5)
    raise "no response from driver" unless ready
    data, = sock.recvfrom(4096)
    W.decode(data)
  ensure
    sock&.close
  end

  def ask_tcp(packet)
    sock = TCPSocket.new("127.0.0.1", @driver_port)
    sock.write([packet.bytesize].pack("n") + packet)
    len = sock.read(2).unpack1("n")
    data = sock.read(len)
    W.decode(data)
  ensure
    sock&.close
  end
end
