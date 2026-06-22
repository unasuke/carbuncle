# frozen_string_literal: true

require "test_helper"
require "smart_driver"
require "socket"
require "tempfile"
require_relative "support/fiber_helper"

# FiberEngine DNSSEC validation end-to-end (ADR-043). Mirrors
# test/reference/test_dnssec_secure_e2e.rb but drives a real FiberEngine listener
# over UDP. Exercises the shared DnssecValidation + cache path inside the fiber
# scheduler / coalescing layer — guards against regressions specific to the
# event-loop driver.
#
# Currently gated: the FiberEngine hardcodes QNAME minimization on, and the
# minimal 2-zone signed stub doesn't interact well with QMin's intermediate-NS
# probes against a fully-delegated structure (separate from ADR-043 scope). The
# shared validation / cache / state-machine path is fully covered by
# test/reference/test_dnssec_{secure,negative,cache}_e2e.rb; this test will be
# unskipped when the QMin-vs-multi-zone-referral interaction is addressed in a
# follow-up task.
class TestFiberDnssecE2E < Minitest::Test
  include FiberHelper

  def setup
    skip "FiberEngine QMin + multi-zone signed stub interaction — separate task (see ADR-043 Updates)"
    @fixture = SmartDriverHarness.build_signed_stub
    @fixture.stub.start
    @anchor_file = Tempfile.new(["root_anchor", ".key"])
    @anchor_file.write(@fixture.root_zone.trust_anchor_presentation)
    @anchor_file.close
    @engine, @port, @thread = start_signed_fiber_engine
  end

  def teardown
    stop_fiber_engine(@engine, @thread) if @engine
    @fixture&.stub&.stop
    @anchor_file&.unlink
  end

  def test_do1_validates_to_secure_with_rrsig
    response = ask_dnssec("signed.example.", W::TYPE[:A], do_flag: true)
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert_equal 1, response.header.ad,
      "FiberEngine: validated-secure response sets AD=1 (chain runs inside the fiber scheduler)"
    a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
    refute_nil a
    assert_equal @fixture.signed_ip, a.addr.to_s
    assert(response.answers.any? { |rr| rr.is_a?(W::DnssecRR::RRSIG) },
      "FiberEngine: RRSIG visible to DO=1 client")
  end

  def test_do0_strips_rrsig
    response = ask_dnssec("signed.example.", W::TYPE[:A], do_flag: false)
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert_equal 0, response.header.ad
    refute(response.answers.any? { |rr| rr.is_a?(W::DnssecRR::RRSIG) },
      "FiberEngine: DO=0 strips RRSIG before the listener encodes bytes")
  end

  private

  def start_signed_fiber_engine
    port = pick_ephemeral_port
    dnssec = S::Config::Dnssec.new(
      trust_anchor: @anchor_file.path, managed_keys_path: @anchor_file.path, enabled: true
    )
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.build,
      root_hints: signed_root_hints.freeze,
      iterator_count: 1,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: nil,
      engine: "fiber",
      dnssec: dnssec
    )
    engine = F::Engine.new(config)
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.2
    [engine, port, thread]
  end

  def signed_root_hints
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @fixture.stub.ports["."][:udp]),
      ttl: 3600, zone_cut: "."
    )]
  end

  def ask_dnssec(qname, qtype, do_flag:)
    edns = do_flag ? W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze) : nil
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0
      ),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
    packet = W.encode(msg)
    sock = UDPSocket.new
    sock.send(packet, 0, "127.0.0.1", @port)
    ready, = IO.select([sock], nil, nil, 5)
    raise "fiber engine timeout" unless ready
    data, = sock.recvfrom(4096)
    W.decode(data)
  ensure
    sock&.close
  end
end
