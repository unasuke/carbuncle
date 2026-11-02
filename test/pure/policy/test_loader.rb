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

  # Phase 6 spec F-5 (R-40): `*.example.com` in a hosts / plain list is a
  # suffix rule, and dropped entries are counted by reason.
  def test_plain_wildcard_goes_to_the_suffix_collector
    suffix = []
    domains = L.parse_plain("*.ads.example\nplain.example\n", suffix: suffix)
    assert_equal %w[plain.example.], domains
    assert_equal %w[ads.example.], suffix
  end

  def test_hosts_wildcard_goes_to_the_suffix_collector
    suffix = []
    domains = L.parse_hosts("0.0.0.0 *.Tracker.Example a.example\n", suffix: suffix)
    assert_equal %w[a.example.], domains
    assert_equal %w[tracker.example.], suffix
  end

  def test_a_star_elsewhere_is_invalid
    stats = {non_ascii: 0, invalid: 0}
    suffix = []
    assert_empty L.parse_plain("foo*.example.com\na.*.example.com\n*example.com\n*.\n", suffix: suffix, stats: stats)
    assert_empty suffix
    assert_equal({non_ascii: 0, invalid: 4}, stats)
  end

  def test_dropped_entries_are_counted_by_reason
    stats = {non_ascii: 0, invalid: 0}
    text = "bücher.example\n例え.jp\n!@#bad\ngood.example\n"
    assert_equal %w[good.example.], L.parse_plain(text, stats: stats)
    assert_equal({non_ascii: 2, invalid: 1}, stats)
  end

  def test_adblock_counts_rules_whose_domain_is_dropped
    stats = {non_ascii: 0, invalid: 0}
    L.parse_adblock("||bücher.example^\n||ok.example^\n||bad_*^\n", stats: stats)
    assert_equal({non_ascii: 1, invalid: 1}, stats)
  end
end
