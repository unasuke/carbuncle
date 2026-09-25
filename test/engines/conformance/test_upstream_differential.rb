# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"
require "securerandom"

# Phase 3 spec §7 — Conformance differential for the upstream-resolution cases.
#
# All three drivers (SyncDriver / FiberEngine / RactorEngine) resolve against
# the same stub authoritative (reached via AddrPort root hints, as proven
# feasible by test_coalescing.rb) and must agree on rcode + AD bit + the answer
# RR set (name / type / rdata). TTL is intentionally excluded: served TTLs are
# aged by time-in-cache, so three drivers hit at slightly different instants
# would differ by whole seconds and flake. TTL correctness is covered by
# test/pure/cache/*.
#
# A fourth system is the FiberEngine with upstream.adot on (ADoT spec §7.4): the
# stub also speaks DoT, and the cases run twice — once while the probe is in
# flight, once DoT-only — and must still agree with the SyncDriver.
class TestUpstreamDifferential < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  ER = Carbuncle::Resolver::Engines::Ractor
  EF = Carbuncle::Resolver::Engines::Fiber

  CASES = [
    {desc: "A record", qname: "host.example.com.", qtype: W::TYPE[:A]},
    {desc: "CNAME chain", qname: "cname.example.com.", qtype: W::TYPE[:A]},
    {desc: "NXDOMAIN", qname: "nope.example.com.", qtype: W::TYPE[:A]}
  ].freeze

  def setup
    @stub = build_stub
    @stub.start
    @sync_driver, @sync_port, @sync_thread = start_sync_driver
    @fiber_engine, @fiber_port, @fiber_thread = start_fiber_engine
    @adot_engine, @adot_port, @adot_thread = start_fiber_engine(adot: true)
    @ractor_engine, @ractor_port, @ractor_thread = start_ractor_engine
  end

  def teardown
    @sync_driver&.stop
    join(@sync_thread)
    @fiber_engine&.stop
    join(@fiber_thread)
    @adot_engine&.stop
    join(@adot_thread)
    @ractor_engine&.stop
    join(@ractor_thread)
    @stub.stop
  end

  def test_upstream_cases_match_across_drivers
    CASES.each do |c|
      sync = ask(@sync_port, c)
      fiber = ask(@fiber_port, c)
      ractor = ask(@ractor_port, c)
      adot = ask(@adot_port, c)

      [["fiber", fiber], ["ractor", ractor], ["fiber+adot (probing)", adot]].each do |label, resp|
        assert_equal sync.header.rcode, resp.header.rcode,
          "rcode mismatch for #{c[:desc]} — sync=#{sync.header.rcode}, #{label}=#{resp.header.rcode}"
        assert_equal sync.header.ad, resp.header.ad,
          "AD mismatch for #{c[:desc]} — sync=#{sync.header.ad}, #{label}=#{resp.header.ad}"
        assert_equal answer_set(sync), answer_set(resp),
          "answer set mismatch for #{c[:desc]} — sync=#{answer_set(sync).inspect}, #{label}=#{answer_set(resp).inspect}"
      end
    end
  end

  def test_adot_dot_only_answers_match_the_sync_driver
    # Warm up on a name outside CASES so the probe completes without putting
    # any case's answer into the ADoT engine's cache.
    ask(@adot_port, {desc: "warm-up", qname: "warm.example.com.", qtype: W::TYPE[:A]})
    wait_until { @adot_engine.adot.record_for("127.0.0.1")&.status == :success }
    CASES.each do |c|
      sync = ask(@sync_port, c)
      udp_before = @stub.count(:udp)
      adot = ask(@adot_port, c)
      assert_equal udp_before, @stub.count(:udp), "#{c[:desc]}: the ADoT engine sent no Do53"
      assert_equal sync.header.rcode, adot.header.rcode, "rcode mismatch for #{c[:desc]} over DoT"
      assert_equal answer_set(sync), answer_set(adot), "answer set mismatch for #{c[:desc]} over DoT"
    end
  end

  private

  def join(thread)
    thread&.join(3)
  rescue
    nil
  end

  # Compare answers by (name, type, rdata) — TTL excluded.
  def answer_set(msg)
    msg.answers.map { |rr| [rr.name.downcase, rr.class.name.split("::").last, rdata_str(rr)] }.sort
  end

  def rdata_str(rr)
    case rr
    when W::RR::A, W::RR::AAAA then rr.addr.to_s
    when W::RR::CNAME then rr.target.downcase
    else rr.inspect
    end
  end

  def build_stub
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    records = [
      W::RR::A.new(name: "host.example.com.", ttl: 60, addr: IPAddr.new("203.0.113.10").freeze),
      W::RR::CNAME.new(name: "cname.example.com.", ttl: 60, target: "host.example.com.")
    ]
    StubAuthoritative.new(dot: :serve, zones: [
      StubAuthoritative::Zone.new(name: "example.com.", records: records, soa: soa, referrals: {})
    ])
  end

  def root_hints
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @stub.ports["example.com."][:udp]),
      ttl: 3600, zone_cut: "."
    )]
  end

  def start_sync_driver
    driver = R::SyncDriver.new(
      listen: "127.0.0.1:0",
      root_hints: root_hints,
      limits: S::LIMITS_V0,
      policy_snapshot: P.build(block_exact: []),
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(io: StringIO.new, level: :error)
    )
    thread = Thread.new { driver.start }
    wait_until { driver.listen_port && driver.listen_port > 0 }
    [driver, driver.listen_port, thread]
  end

  def start_fiber_engine(adot: false)
    config = engine_config(port: pick_ephemeral_port, engine: "fiber", control_socket: nil, adot: adot)
    dot_port = @stub.ports["example.com."][:dot]
    engine = adot ? EF::Engine.new(config, adot_port_for: ->(_) { dot_port }) : EF::Engine.new(config)
    port = engine.config.listen_specs.first[:port]
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.1
    [engine, port, thread]
  end

  def start_ractor_engine
    port = pick_ephemeral_port
    engine = ER::Engine.new(engine_config(port: port, engine: "ractor", control_socket: "/tmp/carbuncle-updiff-#{port}.sock"))
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.1
    [engine, port, thread]
  end

  def engine_config(port:, engine:, control_socket:, adot: false)
    upstream = S::Config::Upstream.new(mode: :iterative, forwarders: [].freeze,
      adot: adot ? S::Config::Adot.new(enabled: true, state_path: nil) : S::Config::Adot::DISABLED)
    S::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.build(block_exact: []),
      root_hints: root_hints.freeze,
      iterator_count: 2,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: control_socket,
      engine: engine,
      upstream: upstream
    )
  end

  def pick_ephemeral_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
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

  def ask(port, c)
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: [W::Question.new(qname: c[:qname], qtype: c[:qtype], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    s = UDPSocket.new
    s.send(W.encode(msg), 0, "127.0.0.1", port)
    ready, = IO.select([s], nil, nil, 8)
    raise "no response from port #{port} for #{c[:desc]}" unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end
end
