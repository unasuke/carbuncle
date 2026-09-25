# frozen_string_literal: true

require "test_helper"

# Pure::Adot (ADoT spec §4.1 / §7.1): decide's rule order, the transitions,
# and response_matches?.
class TestPureAdot < Minitest::Test
  A = Carbuncle::Resolver::Pure::Adot
  W = Carbuncle::Resolver::Pure::Wire

  PARAMS = A::Params.new(persistence_ms: 1000, damping_ms: 500)
  NOW = 1_000_000

  def rec(**fields)
    A::EMPTY.with(**fields)
  end

  def decide(record, now: NOW, established: false)
    A.decide(record, now: now, params: PARAMS, established: established)
  end

  # --- decide ---------------------------------------------------------------

  def test_established_is_encrypted_only_whatever_the_status
    [A::EMPTY, rec(status: :fail, completed: NOW), rec(status: :timeout, completed: NOW)].each do |r|
      assert_equal :encrypted_only, decide(r, established: true), r.inspect
    end
  end

  def test_success_within_persistence_is_encrypted_only
    assert_equal :encrypted_only, decide(rec(status: :success, last_response: NOW - 999))
  end

  def test_success_at_or_past_persistence_probes_again
    assert_equal :do53_and_probe, decide(rec(status: :success, last_response: NOW - 1000))
    assert_equal :do53_and_probe, decide(rec(status: :success, last_response: NOW - 5000))
  end

  def test_fail_and_timeout_are_damped
    %i[fail timeout].each do |status|
      assert_equal :do53_only, decide(rec(status: status, completed: NOW - 100)), status
      assert_equal :do53_only, decide(rec(status: status, completed: NOW - 500)), "#{status} at the boundary"
      assert_equal :do53_and_probe, decide(rec(status: status, completed: NOW - 501)), status
    end
  end

  def test_empty_record_probes
    assert_equal :do53_and_probe, decide(A::EMPTY)
  end

  def test_initiated_without_outcome_waits_for_damping
    assert_equal :do53_only, decide(rec(initiated: NOW - 100))
    assert_equal :do53_and_probe, decide(rec(initiated: NOW - 501))
  end

  def test_clock_stepping_back_stays_in_window
    assert_equal :encrypted_only, decide(rec(status: :success, last_response: NOW + 10_000))
    assert_equal :do53_only, decide(rec(status: :fail, completed: NOW + 10_000))
  end

  # --- transitions ----------------------------------------------------------

  def test_transitions
    r = A.initiated(A::EMPTY, now: 1)
    assert_equal rec(initiated: 1), r
    r = A.handshake_ok(r, now: 2)
    assert_equal rec(status: :success, initiated: 1, completed: 2, last_response: 2), r
    r = A.response_received(r, now: 3)
    assert_equal 3, r.last_response
    assert_equal :success, r.status
    r = A.transport_failed(r, now: 4)
    assert_equal [:fail, 4, 3], [r.status, r.completed, r.last_response]
    assert_equal [:fail, 5], A.handshake_failed(r, now: 5).then { [_1.status, _1.completed] }
    assert_equal [:timeout, 6], A.timed_out(r, now: 6).then { [_1.status, _1.completed] }
  end

  # --- response_matches? ----------------------------------------------------

  def query_packet(qname: "ExAmPlE.CoM.", id: 0x1234)
    W.encode(WireBuilder.query(qname: qname, qtype: W::TYPE[:A], id: id))
  end

  def response_to(packet, **overrides)
    q = W.decode(packet)
    resp = WireBuilder.response(query: q, aa: 1, rcode: 0)
    resp = resp.with(header: resp.header.with(**overrides)) unless overrides.empty?
    W.encode(resp)
  end

  def test_matching_response
    pkt = query_packet
    assert A.response_matches?(pkt, response_to(pkt))
  end

  def test_txid_mismatch
    pkt = query_packet
    refute A.response_matches?(pkt, response_to(pkt, id: 0x4321))
  end

  def test_qr_zero
    pkt = query_packet
    refute A.response_matches?(pkt, response_to(pkt, qr: 0))
  end

  def test_qname_case_must_match
    pkt = query_packet(qname: "ExAmPlE.CoM.")
    other = query_packet(qname: "example.com.")
    refute A.response_matches?(pkt, response_to(other))
  end

  def test_qtype_mismatch
    pkt = query_packet
    aaaa = W.encode(WireBuilder.query(qname: "ExAmPlE.CoM.", qtype: W::TYPE[:AAAA], id: 0x1234))
    refute A.response_matches?(pkt, response_to(aaaa))
  end

  def test_undecodable_and_empty
    pkt = query_packet
    refute A.response_matches?(pkt, "\x00\x01garbage".b)
    refute A.response_matches?(pkt, "".b)
    refute A.response_matches?(pkt, nil)
  end
end
