# frozen_string_literal: true

require "test_helper"

class TestWireEdns < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire

  def test_udp_size_roundtrip
    edns = W::Edns.new(
      udp_size: 4096, extended_rcode: 0, version: 0, do_flag: false, options: [].freeze
    )
    msg = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A], edns: edns)
    decoded = W.decode(W.encode(msg))
    refute_nil decoded.edns
    assert_equal 4096, decoded.edns.udp_size
    assert_equal 0, decoded.edns.version
  end

  def test_do_flag_on_and_off
    [true, false].each do |flag|
      edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: flag, options: [].freeze)
      msg = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A], edns: edns)
      decoded = W.decode(W.encode(msg))
      assert_equal flag, decoded.edns.do_flag, "do_flag mismatch (flag=#{flag})"
    end
  end

  def test_unknown_option_preserved
    opt = W::EdnsOption.new(code: 65001, data: "\xde\xad\xbe\xef".b)
    edns = W::Edns.new(udp_size: 4096, extended_rcode: 0, version: 0, do_flag: false, options: [opt].freeze)
    msg = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A], edns: edns)
    decoded = W.decode(W.encode(msg))
    assert_equal 1, decoded.edns.options.length
    assert_equal 65001, decoded.edns.options.first.code
    assert_equal "\xde\xad\xbe\xef".b, decoded.edns.options.first.data
  end
end
