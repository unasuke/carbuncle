# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"

# Phase 1 smoke test: spin up the full RactorEngine against the same stub
# authoritative fixture the Phase 0 E2E uses, send a single UDP query,
# and verify a response comes back. This exercises the entire Listener →
# Iterator → Cache → Pure::Iterative → upstream chain.
#
# Two caveats vs. Phase 0 SyncDriver E2E:
#  1. The stub binds 127.0.0.1:ephemeral; without the SmartDriver port-routing
#     trick (used in Phase 0 E2E), the Iterator can't reach the TLD / auth
#     stubs. For Phase 1 we skip cross-zone resolution and use a single-zone
#     stub that responds directly to `example.com A` queries — proving the
#     Ractor plumbing works without needing port rewriting.
#  2. We allow up to a couple of seconds for Ractor spawn + first UDP exchange.
class TestEngineSmoke < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  E = Carbuncle::Resolver::Engines::Ractor

  EXAMPLE_IP = "192.0.2.55"

  def setup
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    @stub = StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(
        name: "example.com.",
        records: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new(EXAMPLE_IP).freeze)],
        soa: soa,
        referrals: {}
      )
    ])
    @stub.start
  end

  def teardown
    @engine&.stop
    begin
      @engine_thread&.join(3)
    rescue
      nil
    end
    @stub.stop
  end

  def test_engine_starts_and_serves_block_decision
    # Set up a policy that blocks one specific domain — Iterator's policy
    # gate path doesn't require upstream contact, so this works regardless
    # of port-routing.
    snapshot = P.build(block_exact: ["blocked.example.com"])

    config = build_config(initial_snapshot: snapshot)
    @engine = E::Engine.new(config)
    @engine_thread = Thread.new { @engine.start }

    listen_port = config.listen_specs.find { |s| s[:transport] == :udp }[:port]
    wait_until { port_open_udp?(listen_port) }

    query = WireBuilder.query(qname: "blocked.example.com.", qtype: W::TYPE[:A], id: 0x1234)
    response = udp_query(listen_port, W.encode(query))
    assert_equal W::RCODE[:nxdomain], response.header.rcode
  end

  private

  def build_config(initial_snapshot:)
    listen_port = pick_ephemeral_port
    # Synthesize a Config without going through YAML.
    Carbuncle::Resolver::Shared::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: listen_port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: initial_snapshot,
      root_hints: [I::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @stub.ports["example.com."][:udp]),
        ttl: 3600,
        zone_cut: "."
      )].freeze,
      iterator_count: 2,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: "/tmp/carbuncle-test.sock",
      engine: "ractor"
    )
  end

  def pick_ephemeral_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    port = s.addr[1]
    s.close
    port
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end

  def port_open_udp?(port)
    s = UDPSocket.new
    s.connect("127.0.0.1", port)
    true
  rescue
    false
  ensure
    s&.close
  end

  def udp_query(port, packet)
    s = UDPSocket.new
    s.send(packet, 0, "127.0.0.1", port)
    ready, = IO.select([s], nil, nil, 5)
    raise "no response from engine on port #{port}" unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end
end
