# frozen_string_literal: true

require "test_helper"

class TestDnssecResponseBits < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  R = Carbuncle::Resolver::Pure::DNSSEC::Response
  S = Carbuncle::Resolver::Shared

  def query(do_flag: false, ad: 0, cd: 0)
    edns = do_flag ? W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze) : nil
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: ad, cd: cd, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: 1)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def root_hints
    [I::NSCandidate.new(name: "a.root.", addr: IPAddr.new("198.41.0.4"), ttl: 3600, zone_cut: ".")]
  end

  # === outgoing query DO bit ===

  def test_outgoing_query_has_no_do_by_default
    state = I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints)
    state = drive_to_query(state)
    packet = W.decode(state.pending.fetch(:packet))
    assert_nil packet.edns, "non-DNSSEC query must not carry EDNS/DO"
  end

  def test_outgoing_query_sets_do_when_dnssec
    state = I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints, dnssec: true)
    state = drive_to_query(state)
    packet = W.decode(state.pending.fetch(:packet))
    refute_nil packet.edns
    assert packet.edns.do_flag, "DNSSEC query must set DO=1"
  end

  # Drive the pure state machine until it has a packet queued (:need_query).
  def drive_to_query(state)
    50.times do
      action = I.next_action(state)
      case action[0]
      when :cache_lookup then state = I.apply_cache_hit(state, nil)
      when :delegation_lookup then state = I.apply_delegation(state, nil)
      when :now then state = I.apply_clock(state, 1.0)
      when :random_bytes then state = I.apply_random_bytes(state, "\x12\x34\x00\x00abcdefghijklmnop".b)
      when :query_ns then return state
      else return state
      end
    end
    flunk "did not reach :query_ns"
  end

  # === response_skeleton AD / CD ===

  def test_response_skeleton_ad_default_zero
    msg = I.response_skeleton(query(do_flag: true), rcode: 0)
    assert_equal 0, msg.header.ad
  end

  def test_response_skeleton_ad_set
    msg = I.response_skeleton(query(do_flag: true), rcode: 0, ad: 1)
    assert_equal 1, msg.header.ad
  end

  def test_response_skeleton_echoes_cd
    msg = I.response_skeleton(query(cd: 1), rcode: 0)
    assert_equal 1, msg.header.cd
  end

  def test_response_skeleton_carries_edns_options
    ede = Carbuncle::Resolver::Pure::DNSSEC::EDE.option_for(:signature_expired)
    msg = I.response_skeleton(query(do_flag: true), rcode: W::RCODE[:servfail], edns_options: [ede])
    assert_equal 1, msg.edns.options.length
    assert_equal 15, msg.edns.options.first.code
  end

  # === Response decision helpers ===

  def test_fail_closed_on_bogus
    assert R.fail_closed?(:bogus)
    refute R.fail_closed?(:secure)
    refute R.fail_closed?(:insecure)
  end

  def test_ad_bit_requires_secure_and_do_or_ad
    assert R.ad_bit?(:secure, query(do_flag: true))
    assert R.ad_bit?(:secure, query(ad: 1))
    refute R.ad_bit?(:secure, query) # neither DO nor AD signalled
    refute R.ad_bit?(:insecure, query(do_flag: true))
    refute R.ad_bit?(:bogus, query(do_flag: true))
  end

  def test_cd_passthrough
    assert R.cd_passthrough?(query(cd: 1))
    refute R.cd_passthrough?(query(cd: 0))
  end

  def test_ad_value
    assert_equal 1, R.ad_value(:secure, query(do_flag: true))
    assert_equal 0, R.ad_value(:secure, query)
  end
end
