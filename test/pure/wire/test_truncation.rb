# frozen_string_literal: true

require "test_helper"

# Phase 6 spec C-6 (R-21): a UDP response larger than the client can take is
# cut down to header + question + OPT with TC=1, so the client retries over
# TCP instead of losing the datagram (RFC 6891 §7, RFC 2181 §9).
class TestWireTruncation < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  LIMITS = Carbuncle::Resolver::Shared::LIMITS_V0

  def query(udp_size: nil)
    edns = udp_size ? W::Edns.new(udp_size: udp_size, extended_rcode: 0, version: 0, do_flag: false, options: [].freeze) : nil
    W::Message.new(
      header: W::Header.new(id: 0x1234, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0, z: 0, ad: 0, cd: 0,
        rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: "big.example.", qtype: W::TYPE[:TXT], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  # A response with `count` 200-byte TXT records.
  def response_bytes(q, count)
    answers = Array.new(count) { |i| W::RR::TXT.new(name: "big.example.", ttl: 60, strings: [i.to_s + "x" * 200].freeze) }
    msg = W::Message.new(
      header: q.header.with(qr: 1, ra: 1, an_count: answers.length),
      questions: q.questions, answers: answers.freeze, authority: [].freeze, additional: [].freeze,
      edns: q.edns
    )
    W.encode(msg)
  end

  def test_small_response_passes_through_untouched
    q = query
    bytes = response_bytes(q, 1)
    assert_same bytes, W.fit_udp(bytes, q, LIMITS)
  end

  # The response that broke an iOS client: no EDNS, eight A records for a
  # 47-byte name. Uncompressed (before ADR-075) it was 551 bytes and went out
  # TC=1 with no answers, and the client's path never retried over TCP.
  # Compressed it is 191 bytes and goes out whole.
  def test_eight_a_records_for_a_long_name_fit_without_edns
    qname = "1311833605-atari-embeds.googleusercontent.com."
    q = W::Message.new(
      header: query.header,
      questions: [W::Question.new(qname: qname, qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    answers = (150..157).map { |i| W::RR::A.new(name: qname, ttl: 300, addr: IPAddr.new("142.251.#{i}.13").freeze) }
    bytes = W.encode(q.with(header: q.header.with(qr: 1, ra: 1, an_count: 8), answers: answers.freeze))

    assert_same bytes, W.fit_udp(bytes, q, LIMITS)
  end

  def test_no_edns_caps_at_512
    q = query
    bytes = response_bytes(q, 5)
    assert_operator bytes.bytesize, :>, 512
    out = W.decode(W.fit_udp(bytes, q, LIMITS))
    assert_equal 1, out.header.tc
    assert_empty out.answers
    assert_equal 0, out.header.an_count
    assert_equal 0x1234, out.header.id
    assert_equal "big.example.", out.questions.first.qname
  end

  def test_edns_buffer_is_honoured
    q = query(udp_size: 1232)
    fits = response_bytes(q, 5)
    assert_operator fits.bytesize, :<, 1232
    assert_same fits, W.fit_udp(fits, q, LIMITS), "fits in the advertised buffer"
    big = response_bytes(q, 8)
    out = W.decode(W.fit_udp(big, q, LIMITS))
    assert_equal 1, out.header.tc
    refute_nil out.edns, "OPT stays so the client still sees EDNS"
  end

  def test_advertised_size_below_512_counts_as_512
    q = query(udp_size: 100)
    bytes = response_bytes(q, 1)
    assert_operator bytes.bytesize, :<, 512
    assert_same bytes, W.fit_udp(bytes, q, LIMITS)
  end

  def test_advertised_size_is_capped_by_max_response_bytes_edns
    q = query(udp_size: 65_000)
    bytes = response_bytes(q, 25) # ~5 KB > 4096
    out = W.decode(W.fit_udp(bytes, q, LIMITS))
    assert_equal 1, out.header.tc
  end
end
