# frozen_string_literal: true

require "test_helper"

# Phase 5 DoH spec §7.1 — Pure::Doh. Everything the HTTP layer decides is
# derived here, so these run without a server.
class TestPureDoh < Minitest::Test
  D = Carbuncle::Resolver::Pure::Doh
  W = Carbuncle::Resolver::Pure::Wire

  PATH = "/dns-query"
  MAX = 65_535

  # --- decode_dns_param -------------------------------------------------

  def test_decode_dns_param_round_trips_unpadded_base64url
    raw = "\x00\x01\xFF\xFEabc".b
    encoded = [raw].pack("m0").tr("+/", "-_").delete("=")
    assert_equal raw, D.decode_dns_param(encoded)
  end

  def test_decode_dns_param_rejects_padding
    # RFC 8484 §6 specifies base64url *without* padding.
    padded = ["x" * 4].pack("m0").tr("+/", "-_")
    assert_includes padded, "="
    assert_nil D.decode_dns_param(padded)
  end

  def test_decode_dns_param_rejects_standard_base64_alphabet
    assert_nil D.decode_dns_param("ab+d")
    assert_nil D.decode_dns_param("ab/d")
  end

  def test_decode_dns_param_rejects_empty_and_non_string
    assert_nil D.decode_dns_param("")
    assert_nil D.decode_dns_param(nil)
  end

  def test_decode_dns_param_does_not_strip_whitespace_or_newlines
    valid = "YWJjZA"
    refute_nil D.decode_dns_param(valid)
    assert_nil D.decode_dns_param(" #{valid}")
    assert_nil D.decode_dns_param("#{valid} ")
    assert_nil D.decode_dns_param("#{valid}\n")
  end

  def test_decode_dns_param_rejects_undecodable_length
    # 5 chars -> length % 4 == 1, which has no valid decoding.
    assert_nil D.decode_dns_param("YWJjZ" + "A" * 4 + "Z")
  end

  # --- normalize_media_type ---------------------------------------------

  def test_normalize_media_type_drops_parameters_and_case
    assert_equal D::MEDIA_TYPE, D.normalize_media_type("application/dns-message")
    assert_equal D::MEDIA_TYPE, D.normalize_media_type("application/dns-message; charset=utf-8")
    assert_equal D::MEDIA_TYPE, D.normalize_media_type("Application/DNS-Message")
    assert_equal D::MEDIA_TYPE, D.normalize_media_type("  application/dns-message  ")
  end

  def test_normalize_media_type_nil_and_empty
    assert_nil D.normalize_media_type(nil)
    assert_nil D.normalize_media_type("")
    assert_nil D.normalize_media_type("   ")
  end

  # --- max_age ----------------------------------------------------------

  def a_rr(ttl, name: "example.com.")
    W::RR::A.new(name: name, ttl: ttl, addr: IPAddr.new("192.0.2.1").freeze)
  end

  def wire_message(answers: [], authority: [], additional: [])
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 1, z: 0,
        ad: 0, cd: 0, rcode: 0, qd_count: 1,
        an_count: answers.length, ns_count: authority.length, ar_count: additional.length),
      questions: [W::Question.new(qname: "example.com.", qtype: 1, qclass: 1)],
      answers: answers, authority: authority, additional: additional, edns: nil
    )
  end

  def test_max_age_is_minimum_of_answer_and_authority
    msg = wire_message(answers: [a_rr(300), a_rr(120)], authority: [a_rr(60)])
    assert_equal 60, D.max_age(msg)
  end

  def test_max_age_ignores_additional
    # glue and OPT do not describe how long the answer is good for.
    msg = wire_message(answers: [a_rr(300)], additional: [a_rr(5)])
    assert_equal 300, D.max_age(msg)
  end

  def test_max_age_zero_when_any_ttl_is_zero
    assert_equal 0, D.max_age(wire_message(answers: [a_rr(300), a_rr(0)]))
  end

  def test_max_age_zero_when_no_rrs
    assert_equal 0, D.max_age(wire_message)
  end

  # --- classify ---------------------------------------------------------

  def classify(method:, path: PATH, content_type: D::MEDIA_TYPE, body_size: 12,
    query_pairs: [], max_body_bytes: MAX)
    D.classify(method: method, path: path, expected_path: PATH,
      content_type: content_type, body_size: body_size,
      query_pairs: query_pairs, max_body_bytes: max_body_bytes)
  end

  def dns_pairs(bytes = "\x00\x00query".b)
    [["dns", [bytes].pack("m0").tr("+/", "-_").delete("=")]]
  end

  def test_classify_accepts_post_and_get
    assert_equal :ok, classify(method: "POST")
    assert_equal :ok, classify(method: "GET", query_pairs: dns_pairs)
  end

  def test_classify_lowercase_method_is_upcased
    assert_equal :ok, classify(method: "get", query_pairs: dns_pairs)
  end

  def test_classify_path_mismatch_wins_over_everything
    # Order matters: a wrong path is 404 even for a bad method, so a huge body
    # aimed at a typo'd path is never read.
    assert_equal :not_found, classify(method: "DELETE", path: "/wrong")
    assert_equal :not_found, classify(method: "POST", path: "/dns-query/")
    assert_equal :not_found, classify(method: "POST", path: "/DNS-QUERY")
  end

  def test_classify_rejects_other_methods
    %w[OPTIONS HEAD PUT DELETE PATCH].each do |verb|
      assert_equal :method_not_allowed, classify(method: verb), verb
    end
  end

  def test_classify_post_requires_the_dns_message_media_type
    assert_equal :unsupported_media_type, classify(method: "POST", content_type: "application/json")
    assert_equal :unsupported_media_type, classify(method: "POST", content_type: nil)
    assert_equal :unsupported_media_type, classify(method: "POST", content_type: "")
  end

  def test_classify_post_media_type_ignores_parameters_and_case
    assert_equal :ok, classify(method: "POST", content_type: "Application/DNS-Message; charset=utf-8")
  end

  def test_classify_media_type_is_checked_before_size
    assert_equal :unsupported_media_type,
      classify(method: "POST", content_type: "text/plain", body_size: MAX + 1)
  end

  def test_classify_post_oversized_and_empty
    assert_equal :payload_too_large, classify(method: "POST", body_size: MAX + 1)
    assert_equal :ok, classify(method: "POST", body_size: MAX)
    assert_equal :bad_request, classify(method: "POST", body_size: 0)
  end

  def test_classify_get_requires_exactly_one_dns_pair
    assert_equal :bad_request, classify(method: "GET", query_pairs: [])
    assert_equal :bad_request, classify(method: "GET", query_pairs: [["dns", ""]])
    assert_equal :bad_request, classify(method: "GET", query_pairs: [["DNS", "YWJjZA"]])
    assert_equal :bad_request, classify(method: "GET", query_pairs: dns_pairs + [["foo", "1"]])
    assert_equal :bad_request, classify(method: "GET", query_pairs: dns_pairs + dns_pairs)
  end

  def test_classify_get_rejects_undecodable_dns
    assert_equal :bad_request, classify(method: "GET", query_pairs: [["dns", "not base64!"]])
  end

  def test_classify_get_checks_size_after_decoding
    big = dns_pairs("x" * (MAX + 1))
    assert_equal :payload_too_large, classify(method: "GET", query_pairs: big)
  end

  def test_classify_post_ignores_the_query_string
    # Only the body is input for POST; a stray ?dns= must not change anything.
    assert_equal :ok, classify(method: "POST", query_pairs: dns_pairs + [["foo", "1"]])
  end

  def test_classify_get_ignores_content_type_and_body_size
    assert_equal :ok, classify(method: "GET", content_type: "text/plain",
      body_size: MAX + 1, query_pairs: dns_pairs)
  end
end
