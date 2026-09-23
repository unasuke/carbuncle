# frozen_string_literal: true

require "test_helper"

# RFC 6303 locally served zones (ADR-060).
class TestLocalZones < Minitest::Test
  LZ = Carbuncle::Resolver::Pure::LocalZones
  W = Carbuncle::Resolver::Pure::Wire

  def query(qname, qtype = W::TYPE[:PTR], qclass: W::CLASS_IN, edns: nil)
    W::Message.new(
      header: W::Header.new(
        id: 0x1234, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0
      ),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: qclass)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  # --- zone list --------------------------------------------------------

  def test_zone_list_is_rfc6303_section_4
    assert_equal 33, LZ::ZONES.size
    assert_equal LZ::ZONES.uniq, LZ::ZONES
    %w[
      10.in-addr.arpa. 16.172.in-addr.arpa. 31.172.in-addr.arpa. 168.192.in-addr.arpa.
      0.in-addr.arpa. 127.in-addr.arpa. 254.169.in-addr.arpa. 2.0.192.in-addr.arpa.
      100.51.198.in-addr.arpa. 113.0.203.in-addr.arpa. 255.255.255.255.in-addr.arpa.
      d.f.ip6.arpa. 8.e.f.ip6.arpa. 9.e.f.ip6.arpa. a.e.f.ip6.arpa. b.e.f.ip6.arpa.
      8.b.d.0.1.0.0.2.ip6.arpa.
    ].each { |z| assert_includes LZ::ZONES, z }
    refute_includes LZ::ZONES, "15.172.in-addr.arpa."
    refute_includes LZ::ZONES, "32.172.in-addr.arpa."
  end

  def test_ipv6_unspecified_and_loopback_zones_have_32_nibbles
    v6 = LZ::ZONES.select { |z| z.end_with?(".ip6.arpa.") && z.count(".") == 34 }
    assert_equal ["#{(["0"] * 32).join(".")}.ip6.arpa.", "1.#{(["0"] * 31).join(".")}.ip6.arpa."], v6
  end

  def test_default_is_shareable
    assert Ractor.shareable?(LZ::DEFAULT)
    assert_equal LZ::ZONES.sort, LZ::DEFAULT.keys.sort
  end

  def test_build_disabled_and_off
    zones = LZ.build(disabled: ["168.192.in-addr.arpa."])
    refute zones.key?("168.192.in-addr.arpa.")
    assert zones.key?("10.in-addr.arpa.")
    assert_empty LZ.build(enabled: false)
  end

  # --- match ------------------------------------------------------------

  def test_match_finds_the_enclosing_zone
    assert_equal "10.in-addr.arpa.", LZ.match(LZ::DEFAULT, "4.3.2.10.in-addr.arpa.")
    assert_equal "168.192.in-addr.arpa.", LZ.match(LZ::DEFAULT, "1.0.168.192.IN-ADDR.ARPA")
    assert_equal "d.f.ip6.arpa.", LZ.match(LZ::DEFAULT, "1.2.3.d.f.ip6.arpa.")
    assert_equal "10.in-addr.arpa.", LZ.match(LZ::DEFAULT, "10.in-addr.arpa.")
  end

  def test_match_is_label_aligned
    assert_nil LZ.match(LZ::DEFAULT, "4.3.2.110.in-addr.arpa.")
    assert_nil LZ.match(LZ::DEFAULT, "1.0.15.172.in-addr.arpa.")
    assert_nil LZ.match(LZ::DEFAULT, "in-addr.arpa.")
    assert_nil LZ.match(LZ::DEFAULT, "8.8.8.8.in-addr.arpa.")
    assert_nil LZ.match(LZ::DEFAULT, "example.com.")
  end

  def test_match_honours_disabled_zones
    zones = LZ.build(disabled: ["168.192.in-addr.arpa."])
    assert_nil LZ.match(zones, "1.0.168.192.in-addr.arpa.")
  end

  # --- answer -----------------------------------------------------------

  def test_below_apex_is_authoritative_nxdomain_with_soa
    r = LZ.answer(LZ::DEFAULT, query("1.0.168.192.in-addr.arpa."))
    assert_equal W::RCODE[:nxdomain], r.header.rcode
    assert_equal 1, r.header.aa
    assert_equal 1, r.header.qr
    assert_equal 0x1234, r.header.id
    assert_empty r.answers
    assert_equal 1, r.authority.size
    soa = r.authority.first
    assert_kind_of W::RR::SOA, soa
    assert_equal "168.192.in-addr.arpa.", soa.name
    assert_equal "168.192.in-addr.arpa.", soa.mname
    assert_equal "nobody.invalid.", soa.rname
    assert_equal 10800, soa.ttl
    assert_equal 10800, soa.minimum
  end

  def test_apex_soa_ns_any_and_nodata
    zone = "10.in-addr.arpa."
    soa = LZ.answer(LZ::DEFAULT, query(zone, W::TYPE[:SOA]))
    assert_equal W::RCODE[:noerror], soa.header.rcode
    assert_equal 1, soa.header.aa
    assert_equal [W::RR::SOA], soa.answers.map(&:class)
    assert_empty soa.authority

    ns = LZ.answer(LZ::DEFAULT, query(zone, W::TYPE[:NS]))
    assert_equal [W::RR::NS.new(name: zone, ttl: 10800, nsdname: zone)], ns.answers

    any = LZ.answer(LZ::DEFAULT, query(zone, W::TYPE[:ANY]))
    assert_equal [W::RR::SOA, W::RR::NS], any.answers.map(&:class)

    nodata = LZ.answer(LZ::DEFAULT, query(zone, W::TYPE[:PTR]))
    assert_equal W::RCODE[:noerror], nodata.header.rcode
    assert_empty nodata.answers
    assert_equal [W::RR::SOA], nodata.authority.map(&:class)
  end

  def test_not_ours_returns_nil
    assert_nil LZ.answer(LZ::DEFAULT, query("8.8.8.8.in-addr.arpa."))
    assert_nil LZ.answer(LZ::DEFAULT, query("1.0.0.10.in-addr.arpa.", qclass: 3))
    assert_nil LZ.answer(LZ.build(enabled: false), query("1.0.0.10.in-addr.arpa."))
  end

  def test_answer_round_trips_through_the_codec_with_edns
    edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: 1, options: [].freeze)
    r = LZ.answer(LZ::DEFAULT, query("1.0.0.127.in-addr.arpa.", edns: edns))
    decoded = W.decode(W.encode(r))
    assert_equal W::RCODE[:nxdomain], decoded.header.rcode
    assert_equal 1, decoded.header.aa
    assert_equal 0, decoded.header.ad
    assert_equal "127.in-addr.arpa.", decoded.authority.first.name
    refute_nil decoded.edns
  end
end
