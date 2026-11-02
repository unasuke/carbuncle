# frozen_string_literal: true

require "test_helper"

# Phase 5 DoT (ADR-044). Pure::Forwarding builds the upstream query and rebuilds
# the client response. No I/O — pure transforms over Wire messages.
class TestForwardingQueryBuilder < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  F = Carbuncle::Resolver::Pure::Forwarding

  def client_query(qname: "Example.COM.", qtype: W::TYPE[:A], id: 0xABCD, rd: 1, cd: 0, edns: nil)
    W::Message.new(
      header: W::Header.new(id: id, qr: 0, opcode: 0, aa: 0, tc: 0, rd: rd, ra: 0,
        z: 0, ad: 0, cd: cd, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def edns(do_flag:)
    W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: do_flag, options: [].freeze)
  end

  def test_build_query_dnssec_on_sets_do_and_cd
    packet, txid = F.build_query(client_query, dnssec: true)
    msg = W.decode(packet)
    assert_equal txid, msg.header.id
    assert_equal 1, msg.header.rd
    assert_equal 1, msg.header.cd, "dnssec ON must send CD=1 to suppress upstream validation"
    assert msg.edns.do_flag, "dnssec ON must set DO=1"
    assert_equal 1232, msg.edns.udp_size
  end

  def test_build_query_dnssec_off_mirrors_client_do_cd
    packet, = F.build_query(client_query(cd: 1, edns: edns(do_flag: true)), dnssec: false)
    msg = W.decode(packet)
    assert_equal 1, msg.header.cd, "dnssec OFF must mirror client CD"
    assert msg.edns.do_flag, "dnssec OFF must mirror client DO"

    packet2, = F.build_query(client_query(cd: 0, edns: nil), dnssec: false)
    msg2 = W.decode(packet2)
    assert_equal 0, msg2.header.cd
    refute msg2.edns.do_flag, "no client EDNS -> DO=0 upstream"
  end

  def test_build_query_preserves_question_case
    packet, = F.build_query(client_query(qname: "MixedCase.Example.COM."), dnssec: true)
    msg = W.decode(packet)
    assert_equal "MixedCase.Example.COM.", msg.questions.first.qname, "no 0x20; question copied case-preserved"
  end

  def test_build_query_fresh_random_txid
    txids = Array.new(20) { F.build_query(client_query, dnssec: true).last }
    assert_operator txids.uniq.size, :>, 1, "TXID must be randomized per build"
  end

  def test_parse_response_accepts_matching
    cq = client_query
    packet, txid = F.build_query(cq, dnssec: true)
    upstream = WireBuilder.response(query: W.decode(packet),
      answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.1").freeze)])
    bytes = W.encode(upstream)
    msg = F.parse_response(bytes, txid, cq)
    refute_nil msg
    assert_equal txid, msg.header.id
  end

  def test_parse_response_rejects_txid_mismatch
    cq = client_query
    _, txid = F.build_query(cq, dnssec: true)
    other = WireBuilder.response(query: client_query(id: (txid + 1) % 65_536))
    assert_nil F.parse_response(W.encode(other), txid, cq)
  end

  def test_parse_response_rejects_question_mismatch
    cq = client_query(qname: "example.com.")
    _, txid = F.build_query(cq, dnssec: true)
    wrong = WireBuilder.response(query: client_query(qname: "evil.com.", id: txid))
    assert_nil F.parse_response(W.encode(wrong), txid, cq)
  end

  def test_parse_response_nil_bytes
    assert_nil F.parse_response(nil, 1, client_query)
  end

  def test_relay_response_rewrites_header_to_client
    cq = client_query(id: 0x4321, rd: 1, edns: edns(do_flag: true))
    upstream = WireBuilder.response(
      query: client_query(id: 0x9999),
      answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.1").freeze)],
      rcode: W::RCODE[:noerror]
    )
    relayed = F.relay_response(upstream, cq)
    assert_equal 0x4321, relayed.header.id, "id must be the client's"
    assert_equal 1, relayed.header.qr
    assert_equal 1, relayed.header.ra, "RA must be set"
    assert_equal 0, relayed.header.aa
    assert_equal 0, relayed.header.ad, "AD cleared (finalize_dnssec sets it when ON)"
    assert_equal 1, relayed.answers.length
    refute_nil relayed.edns, "client sent EDNS -> response carries OPT"
  end

  def test_relay_response_relays_rcode
    cq = client_query
    upstream = WireBuilder.response(query: client_query, rcode: W::RCODE[:nxdomain])
    relayed = F.relay_response(upstream, cq)
    assert_equal W::RCODE[:nxdomain], relayed.header.rcode
  end

  def test_relay_response_no_client_edns_no_opt
    cq = client_query(edns: nil)
    upstream = WireBuilder.response(query: client_query)
    relayed = F.relay_response(upstream, cq)
    assert_nil relayed.edns
  end

  # Phase 6 spec C-6 (R-21): an upstream TC=1 used to be relayed as TC=0, so
  # the client took a truncated answer as complete, and it was cached too.
  def test_relay_response_keeps_upstream_truncation
    cq = client_query
    upstream = WireBuilder.response(query: client_query)
    upstream = upstream.with(header: upstream.header.with(tc: 1))
    relayed = F.relay_response(upstream, cq)
    assert_equal 1, relayed.header.tc
  end

  def test_a_truncated_response_is_not_cached
    cq = client_query
    upstream = WireBuilder.response(
      query: client_query,
      answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.1").freeze)]
    )
    whole = F.relay_response(upstream, cq)
    cut = F.relay_response(upstream.with(header: upstream.header.with(tc: 1)), cq)
    args = {question: cq.questions.first, limits: Carbuncle::Resolver::Shared::LIMITS_V0, now: 0.0}
    refute_nil Carbuncle::Resolver::Shared::CacheWrite.answer_entry(response: whole, **args)
    assert_nil Carbuncle::Resolver::Shared::CacheWrite.answer_entry(response: cut, **args)
  end
end
