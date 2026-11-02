# frozen_string_literal: true

require "test_helper"
require "smart_driver"

# Phase 6 spec §2 criterion 4 (B-4): proving an unsigned answer insecure walks
# DS from the root, which costs upstream queries. Cold, the extra DS / DNSKEY
# queries stay within the name's label count; warm, there are none.
class TestInsecureProofQueryCount < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  T = W::TYPE

  # SignedDriver that records the qtype of every upstream query.
  class CountingDriver < SmartDriverHarness::SignedDriver
    attr_reader :qtypes

    def initialize(**kwargs)
      super
      @qtypes = []
    end

    def route(ns_name, port)
      @port_for_ns[ns_name] = port
    end

    private

    def udp_send_recv_to_port(addr, port, packet, timeout_ms)
      @qtypes << W.decode(packet).questions.first.qtype
      super
    end
  end

  def setup
    now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
    @root = DnssecSigner::Zone.new(".", now: now)
    # The root proves "unsigned." is a delegation without DS: NS, no DS.
    cut = D::NSEC.new(name: "unsigned.", ttl: 300, next_domain: ".",
      types: [T[:NS], T[:RRSIG], T[:NSEC]].freeze)
    root_records = @root.dnskeys + [@root.dnskey_rrset.rrsigs.first, cut, @root.zsk_sign(T[:NSEC], [cut])]
    root_soa = W::RR::SOA.new(name: ".", ttl: 3600, mname: "a.root-servers.test.", rname: "admin.root.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    unsigned_soa = W::RR::SOA.new(name: "unsigned.", ttl: 300, mname: "ns.unsigned.", rname: "admin.unsigned.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    @stub = StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(name: ".", records: root_records, soa: root_soa,
        referrals: {"unsigned." => {ns: ["ns.unsigned."], glue: [{name: "ns.unsigned.", addr: "127.0.0.1"}]}}),
      StubAuthoritative::Zone.new(name: "unsigned.", soa: unsigned_soa, referrals: {},
        records: [W::RR::A.new(name: "www.unsigned.", ttl: 300, addr: IPAddr.new("192.0.2.33").freeze)])
    ])
    @stub.start
    fixture = SmartDriverHarness::SignedFixture.new(@stub, @root, nil, nil)
    @driver = build_driver(fixture)
  end

  def teardown
    @stub&.stop
  end

  def test_cold_cost_is_bounded_and_warm_cost_is_zero
    response = @driver.resolve(query("www.unsigned."), qname_minimization: false)
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert_equal 0, response.header.ad, "an unsigned zone is insecure, not secure"
    refute_nil response.answers.find { |rr| rr.is_a?(W::RR::A) }
    proof_queries = @driver.qtypes.count { |t| t == T[:DS] || t == T[:DNSKEY] }
    assert_operator proof_queries, :<=, 2, "cold: at most one DS/DNSKEY query per label of www.unsigned."

    before = @driver.qtypes.length
    again = @driver.resolve(query("www.unsigned."), qname_minimization: false)
    assert_equal W::RCODE[:noerror], again.header.rcode
    assert_equal before, @driver.qtypes.length, "warm: no upstream query at all"
  end

  private

  def build_driver(fixture)
    anchors = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [fixture.root_zone.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    root_port = @stub.ports["."][:udp]
    driver = CountingDriver.new(
      stub: @stub, root_port: root_port, auth_port: @stub.ports["unsigned."][:udp],
      listen: "127.0.0.1:0",
      root_hints: [Carbuncle::Resolver::Pure::Iterative::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: Carbuncle::Resolver::Reference::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, root_port),
        ttl: 3600, zone_cut: "."
      )],
      limits: Carbuncle::Resolver::Shared::LIMITS_V0,
      policy_snapshot: Carbuncle::Resolver::Pure::Policy.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      cache: Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: 100),
      logger: Carbuncle::Resolver::Shared::JsonLogger.new(io: StringIO.new, level: :error),
      trust_anchors: anchors
    )
    driver.route("ns.unsigned.", @stub.ports["unsigned."][:udp])
    driver
  end

  def query(qname)
    edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 1),
      questions: [W::Question.new(qname: qname, qtype: T[:A], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end
end
