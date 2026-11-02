# frozen_string_literal: true

require "test_helper"
require "tmpdir"

class TestDnssecTrustAnchor < Minitest::Test
  TA = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor
  Config = Carbuncle::Resolver::Shared::Config

  # The real root KSK-2017 DS record.
  ROOT_DS = ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"

  def test_parse_ds
    anchors = TA.parse(ROOT_DS)
    ds = anchors.for(".")[:ds]
    assert_equal 1, ds.length
    assert_equal 20326, ds.first.key_tag
    assert_equal 8, ds.first.algorithm
    assert_equal 2, ds.first.digest_type
    assert_equal 32, ds.first.digest.bytesize # SHA-256
  end

  def test_parse_dnskey_with_comment
    text = ". 172800 IN DNSKEY 257 3 13 aGVsbG8= ; {id = 12345 (ksk)}\n"
    anchors = TA.parse(text)
    key = anchors.for(".")[:dnskeys].first
    assert_equal 257, key.flags
    assert_equal 3, key.protocol
    assert_equal 13, key.algorithm
    assert_equal "hello".b, key.public_key
  end

  def test_parse_multiline_parentheses
    text = <<~ZONE
      ; bootstrap anchor
      .  IN  DNSKEY  257 3 13 (
          aGVsbG8=
          ) ; trailing comment

      . IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
    ZONE
    anchors = TA.parse(text)
    assert_equal 1, anchors.for(".")[:dnskeys].length
    assert_equal 1, anchors.for(".")[:ds].length
    refute anchors.empty?
  end

  def test_empty_anchors
    assert TA.parse("; just a comment\n\n").empty?
    assert_equal [], TA.parse("").for(".")[:ds]
  end

  def test_unsupported_type_raises
    assert_raises(TA::ParseError) { TA.parse(". IN A 1.2.3.4\n") }
  end

  # === Config integration ===

  def with_anchor_file
    Dir.mktmpdir do |dir|
      path = File.join(dir, "root.key")
      File.write(path, ROOT_DS)
      yield dir, path
    end
  end

  # Security review of the F-2 commit: the message reaches set_config callers,
  # so it must not quote the file; only regular files are read, and only up
  # to MAX_FILE_BYTES.
  def test_unsupported_type_message_does_not_quote_the_file
    err = assert_raises(TA::ParseError) { TA.parse("example. IN SECRETTOKEN abc\n") }
    refute_includes err.message, "SECRETTOKEN"
  end

  def test_load_file_rejects_a_non_regular_file
    Dir.mktmpdir do |dir|
      fifo = File.join(dir, "anchor.fifo")
      File.mkfifo(fifo)
      assert_raises(TA::ParseError) { TA.load_file(fifo) }
    end
  end

  def test_load_file_rejects_a_large_file
    Dir.mktmpdir do |dir|
      big = File.join(dir, "big.key")
      File.write(big, ";" * (TA::MAX_FILE_BYTES + 1))
      assert_raises(TA::ParseError) { TA.load_file(big) }
    end
  end

  def test_config_dnssec_enabled
    with_anchor_file do |dir, path|
      cfg = Config.build({dnssec: {trust_anchor: path}})
      assert cfg.dnssec.enabled?
      assert_equal path, cfg.dnssec.trust_anchor
      assert_equal File.join(dir, "carbuncle-managed-keys.json"), cfg.dnssec.managed_keys_path
    end
  end

  def test_config_dnssec_disabled_by_default
    cfg = Config.build({})
    refute cfg.dnssec.enabled?
    assert_nil cfg.dnssec.trust_anchor
  end

  def test_config_dnssec_missing_file_raises
    err = assert_raises(Config::ValidationError) do
      Config.build({dnssec: {trust_anchor: "/nonexistent/root.key"}})
    end
    assert_match(/trust_anchor/, err.message)
  end

  def test_config_dnssec_custom_managed_path
    with_anchor_file do |_dir, path|
      cfg = Config.build({dnssec: {trust_anchor: path, managed_keys_path: "/var/lib/carbuncle/mk.json"}})
      assert_equal "/var/lib/carbuncle/mk.json", cfg.dnssec.managed_keys_path
    end
  end
end
