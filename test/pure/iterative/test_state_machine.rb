# frozen_string_literal: true

require "test_helper"

class TestIterativeStateMachine < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  C = Carbuncle::Resolver::Pure::Cache
  S = Carbuncle::Resolver::Shared

  def root_hints
    [I::NSCandidate.new(name: "a.root-servers.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")]
  end

  def query
    WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
  end

  def fresh_state
    I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints)
  end

  def test_initial_emits_cache_lookup
    action = I.next_action(fresh_state)
    assert_equal :cache_lookup, action[0]
    assert_equal "example.com.", action[1].name_lc
    assert_equal W::TYPE[:A], action[1].qtype
  end

  def neg_entry(kind)
    soa = W::RR::SOA.new(name: "example.com.", ttl: 60, mname: "ns.example.com.", rname: "a.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 60)
    C::Entry.new(owner: "example.com.", type: W::TYPE[:A], rdata: [].freeze, ttl: 60, inserted_at: 0.0,
      dnssec_state: :indeterminate, rrsig: nil, negative: kind, negative_soa: soa)
  end

  # A cached NODATA (NOERROR + no answer) must stay NOERROR on a cache hit;
  # only NXDOMAIN means the name is absent. Both store empty rdata, so the kind
  # has to come from entry.negative, not from rdata.empty?.
  def test_cached_nodata_hit_stays_noerror
    st = I.apply_cache_hit(fresh_state, neg_entry(:nodata))
    assert_equal :done, st.phase
    assert_equal W::RCODE[:noerror], st.final.header.rcode
    assert_empty st.final.answers
  end

  def test_cached_nxdomain_hit_is_nxdomain
    st = I.apply_cache_hit(fresh_state, neg_entry(:nxdomain))
    assert_equal W::RCODE[:nxdomain], st.final.header.rcode
  end

  # Served TTLs must be decremented by the time the entry has spent in cache
  # (RFC 2181 §5.2), so downstream caches don't re-hold them for the full TTL.
  def test_cache_hit_ages_ttl
    rr = W::RR::A.new(name: "example.com.", ttl: 300, addr: IPAddr.new("1.2.3.4").freeze)
    entry = C::Entry.new(owner: "example.com.", type: W::TYPE[:A], rdata: [rr].freeze, ttl: 300,
      inserted_at: 100.0, dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil)
    st = I.apply_cache_hit(fresh_state, entry, 100.0 + 42) # 42s in cache
    a = st.final.answers.find { |r| r.is_a?(W::RR::A) }
    assert_equal 258, a.ttl
  end

  def test_cache_hit_ttl_floored_at_zero
    rr = W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)
    entry = C::Entry.new(owner: "example.com.", type: W::TYPE[:A], rdata: [rr].freeze, ttl: 60,
      inserted_at: 0.0, dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil)
    st = I.apply_cache_hit(fresh_state, entry, 1000.0) # long past expiry window
    assert_equal 0, st.final.answers.first.ttl
  end

  def test_cached_negative_soa_ttl_aged
    st = I.apply_cache_hit(fresh_state, neg_entry(:nodata), 20.0) # neg_entry: inserted_at 0, ttl 60
    soa = st.final.authority.find { |r| r.is_a?(W::RR::SOA) }
    assert_equal 40, soa.ttl
  end

  def test_cache_miss_then_delegation_then_now
    # An answer-cache miss now consults the delegation cache before resolving;
    # a delegation miss (nil) falls back to the root hints and proceeds.
    state = I.apply_cache_hit(fresh_state, nil)
    assert_equal [:delegation_lookup, "example.com."], I.next_action(state)
    state = I.apply_delegation(state, nil)
    assert_equal [:now], I.next_action(state)
  end

  def test_now_then_random_bytes
    state = fresh_state
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    assert_equal [:random_bytes, 18], I.next_action(state)
  end

  def test_random_then_query_ns
    state = fresh_state
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00" * 18)
    action = I.next_action(state)
    assert_equal :query_ns, action[0]
    refute_nil action[1]
    refute_nil action[2]
  end

  def test_done_payload_echoes_client_txid
    state = fresh_state
    entry = C::Entry.new(
      owner: "example.com.", type: W::TYPE[:A],
      rdata: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)].freeze,
      ttl: 60, inserted_at: 100.0, dnssec_state: :indeterminate,
      rrsig: nil, negative: false, negative_soa: nil
    )
    state = I.apply_cache_hit(state, entry)
    action = I.next_action(state)
    assert_equal :done, action[0]
    response = action[1]
    assert_equal query.header.id, response.header.id
    assert_equal 1, response.header.qr
  end

  def test_fail_response_builds_correct_rcode
    msg = I.fail_response(fresh_state, :servfail)
    assert_equal W::RCODE[:servfail], msg.header.rcode
    assert_equal query.header.id, msg.header.id
  end

  def test_fail_response_for_query_no_state_needed
    q = query
    msg = I.fail_response_for_query(q, :refused)
    assert_equal W::RCODE[:refused], msg.header.rcode
    assert_equal q.header.id, msg.header.id
    assert_equal 1, msg.header.qr
    assert_equal 1, msg.header.ra
    assert_empty msg.answers
  end

  def test_fail_response_for_query_supports_all_rcodes
    q = query
    [:servfail, :nxdomain, :formerr, :refused].each do |sym|
      msg = I.fail_response_for_query(q, sym)
      assert_equal W::RCODE[sym], msg.header.rcode, "rcode mismatch for #{sym}"
    end
  end
end
