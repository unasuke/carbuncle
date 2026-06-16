# frozen_string_literal: true

require "test_helper"

class TestDnssecEDE < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  EDE = Carbuncle::Resolver::Pure::DNSSEC::EDE

  def test_code_for_reason
    assert_equal 7, EDE.code_for(:signature_expired)
    assert_equal 8, EDE.code_for(:signature_not_yet_valid)
    assert_equal 9, EDE.code_for(:no_matching_key)
    assert_equal 10, EDE.code_for(:rrsigs_missing)
    # unknown reasons fall back to 6 DNSSEC Bogus
    assert_equal 6, EDE.code_for(:signature_invalid)
    assert_equal 6, EDE.code_for(:something_else)
  end

  def test_option_encoding
    opt = EDE.option_for(:signature_expired)
    assert_equal 15, opt.code
    assert_equal "\x00\x07".b, opt.data
  end

  def test_option_with_extra_text
    opt = EDE.option(6, extra_text: "bad sig")
    assert_equal "\x00\x06bad sig".b, opt.data
    code, extra = EDE.parse(opt)
    assert_equal 6, code
    assert_equal "bad sig", extra
  end

  def test_roundtrip_through_codec
    edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true,
      options: [EDE.option_for(:no_matching_key)].freeze)
    msg = W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: W::RCODE[:servfail],
        qd_count: 0, an_count: 0, ns_count: 0, ar_count: 1),
      questions: [].freeze, answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
    decoded = W.decode(W.encode(msg))
    opt = decoded.edns.options.find { |o| o.code == 15 }
    refute_nil opt
    code, = EDE.parse(opt)
    assert_equal 9, code
  end

  def test_parse_rejects_non_ede
    other = W::EdnsOption.new(code: 10, data: "\x00\x06".b)
    assert_nil EDE.parse(other)
  end
end
