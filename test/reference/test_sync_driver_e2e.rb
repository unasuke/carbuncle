# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "smart_driver"
require "tempfile"

class TestSyncDriverE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  R = Carbuncle::Resolver::Reference
  S = Carbuncle::Resolver::Shared

  # Stub tree + SmartDriver routing live in test/support/smart_driver.rb so the
  # resolve CLI tests can reuse them. Alias the address constants for assertions.
  EXAMPLE_IP = SmartDriverHarness::EXAMPLE_IP
  CNAME_TARGET_IP = SmartDriverHarness::CNAME_TARGET_IP
  SUB_IP = SmartDriverHarness::SUB_IP
  CROSS_ZONE_IP = SmartDriverHarness::CROSS_ZONE_IP
  SIDEQUERY_IP = SmartDriverHarness::SIDEQUERY_IP

  def setup
    @stub = SmartDriverHarness.build_stub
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

  def start_driver
    fixtures = File.expand_path("../support/fixtures", __dir__)
    policy = P.load(
      sources: [{type: :plain, path: "#{fixtures}/blocklist.txt"}],
      allowlist: {path: "#{fixtures}/allowlist.txt"},
      block_mode: :nxdomain
    )
    @driver = SmartDriverHarness.build_driver(stub: @stub, policy: policy)
    @driver_thread = Thread.new { @driver.start }
    100.times do
      break if @driver.listen_port && @driver.listen_port != 0
      sleep 0.01
    end
    sleep 0.05
    @driver_port = @driver.listen_port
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
