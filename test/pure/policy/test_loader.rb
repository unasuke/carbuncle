# frozen_string_literal: true

require "test_helper"

class TestPolicyLoader < Minitest::Test
  L = Carbuncle::Resolver::Pure::Policy::Loader

  def test_hosts_parses_multiple_names_per_line
    text = "0.0.0.0 a.com b.com  c.com   # comment\n"
    assert_equal %w[a.com. b.com. c.com.], L.parse_hosts(text)
  end

  def test_hosts_skips_blank_and_comment_lines
    text = <<~HOSTS
      # full comment
      \t

      127.0.0.1 example.com
    HOSTS
    assert_equal %w[example.com.], L.parse_hosts(text)
  end

  def test_adblock_block_and_allow
    text = <<~AD
      ||ads.example.com^
      @@||safe.example.com^
      ! comment line
    AD
    result = L.parse_adblock(text)
    assert_equal %w[ads.example.com.], result[:block]
    assert_equal %w[safe.example.com.], result[:allow]
  end

  def test_adblock_unsupported_rule_warns
    logged = []
    fake_logger = Object.new
    fake_logger.define_singleton_method(:warn) do |event, **payload|
      logged << [event, payload]
    end
    # Lines starting with `#` are treated as comments per the spec; use a real
    # unsupported rule (cosmetic selector with `##`) but NOT at column 0.
    text = "example.com##.cosmetic-rule\n!comment\n"
    result = L.parse_adblock(text, logger: fake_logger)
    assert_equal [], result[:block]
    assert_equal [], result[:allow]
    assert_equal 1, logged.length
    assert_equal "policy.adblock.unsupported_rule", logged.first[0]
  end

  def test_plain_strips_trailing_whitespace_and_comments
    text = "example.com   \nfoo.bar # comment\n"
    assert_equal %w[example.com. foo.bar.], L.parse_plain(text)
  end

  def test_bom_and_crlf_tolerated
    text = (+"\xEF\xBB\xBFexample.com\r\nfoo.bar\r\n").force_encoding(Encoding::UTF_8)
    assert_equal %w[example.com. foo.bar.], L.parse_plain(text)
  end

  def test_invalid_domain_dropped
    text = "good.example.com\n!@#bad!@#\n"
    assert_equal %w[good.example.com.], L.parse_plain(text)
  end
end
