# frozen_string_literal: true

require "test_helper"
require "tmpdir"

class TestDnssecManagedKeys < Minitest::Test
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  MK = Carbuncle::Resolver::Pure::DNSSEC::ManagedKeys
  TA = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor

  NOW = 1_700_000_000
  HOLD = 100

  def ksk(pub, flags: 257)
    D::DNSKEY.new(name: ".", ttl: 0, flags: flags, protocol: 3, algorithm: 13, public_key: pub.b)
  end

  def zsk(pub)
    D::DNSKEY.new(name: ".", ttl: 0, flags: 256, protocol: 3, algorithm: 13, public_key: pub.b)
  end

  def update(keys, observed, now: NOW, signed: nil)
    signed ||= observed.map { |k| D.key_tag(k) }
    MK.update_zone(keys, observed, signed, now, add_hold_down: HOLD, remove_hold_down: HOLD)
  end

  def state_of(keys, pub)
    keys.find { |k| k.public_key == pub.b }&.state
  end

  def test_bootstrap_dnskey_anchor_is_valid
    anchors = TA.parse(". IN DNSKEY 257 3 13 aGVsbG8=\n")
    state = MK.bootstrap(anchors, NOW)
    assert_equal :valid, state["."].first.state
  end

  def test_new_key_add_pend_then_valid_after_holddown
    k1 = ksk("KEY1")
    # first sighting -> AddPend
    keys = update([], [k1])
    assert_equal :add_pend, state_of(keys, "KEY1")
    # seen again before hold-down -> still AddPend
    keys = update(keys, [k1], now: NOW + 50)
    assert_equal :add_pend, state_of(keys, "KEY1")
    # seen after hold-down -> Valid (AddTime)
    keys = update(keys, [k1], now: NOW + HOLD + 1)
    assert_equal :valid, state_of(keys, "KEY1")
  end

  def test_only_sep_keys_tracked
    keys = update([], [zsk("ZSKONLY")])
    assert_empty keys
  end

  def test_keyrem_addpend_dropped_valid_to_missing
    k1 = ksk("KEY1")
    keys = update([], [k1]) # AddPend
    # KeyRem while AddPend -> dropped
    keys2 = update(keys, [])
    assert_empty keys2
    # promote to Valid, then KeyRem -> Missing
    keys = update(update([], [k1]), [k1], now: NOW + HOLD + 1)
    assert_equal :valid, state_of(keys, "KEY1")
    keys = update(keys, [], now: NOW + HOLD + 2)
    assert_equal :missing, state_of(keys, "KEY1")
    # KeyPres -> back to Valid
    keys = update(keys, [k1], now: NOW + HOLD + 3)
    assert_equal :valid, state_of(keys, "KEY1")
  end

  def test_revoke_marks_revoked_and_excluded_from_anchors
    k1 = ksk("KEY1")
    keys = update(update([], [k1]), [k1], now: NOW + HOLD + 1) # Valid
    revoked = ksk("KEY1", flags: 257 | D::FLAG_REVOKE)
    keys = update(keys, [revoked], now: NOW + HOLD + 2, signed: [D.key_tag(revoked)])
    assert_equal :revoked, state_of(keys, "KEY1")
    assert_empty MK.active_dnskeys(keys, ".")
  end

  def test_revoke_requires_self_signature
    k1 = ksk("KEY1")
    keys = update(update([], [k1]), [k1], now: NOW + HOLD + 1)
    revoked = ksk("KEY1", flags: 257 | D::FLAG_REVOKE)
    # REVOKE bit set but NOT signed by this key -> not honoured as RevBit
    keys = update(keys, [revoked], now: NOW + HOLD + 2, signed: [9999])
    refute_equal :revoked, state_of(keys, "KEY1")
  end

  def test_revoked_purged_after_remove_holddown
    k1 = ksk("KEY1")
    keys = update(update([], [k1]), [k1], now: NOW + HOLD + 1)
    revoked = ksk("KEY1", flags: 257 | D::FLAG_REVOKE)
    keys = update(keys, [revoked], now: NOW + HOLD + 2, signed: [D.key_tag(revoked)])
    # absent and past remove hold-down -> Removed (purged)
    keys = update(keys, [], now: NOW + HOLD + 2 + HOLD + 1)
    assert_empty keys
  end

  def test_active_dnskeys_and_to_anchors
    k1 = ksk("KEY1")
    keys = update(update([], [k1]), [k1], now: NOW + HOLD + 1)
    active = MK.active_dnskeys(keys, ".")
    assert_equal 1, active.length
    assert_equal "KEY1".b, active.first.public_key
    anchors = MK.to_anchors({"." => keys})
    assert_equal 1, anchors.for(".")[:dnskeys].length
  end

  def test_persistence_roundtrip
    k1 = ksk("KEY1")
    keys = update(update([], [k1]), [k1], now: NOW + HOLD + 1)
    Dir.mktmpdir do |dir|
      path = File.join(dir, "managed-keys.json")
      MK.save(path, {"." => keys})
      loaded = MK.load(path)
      assert_equal :valid, loaded["."].first.state
      assert_equal "KEY1".b, loaded["."].first.public_key
      assert_equal keys.first.add_time, loaded["."].first.add_time
    end
  end

  def test_load_missing_file_is_empty
    assert_equal({}, MK.load("/nonexistent/managed-keys.json"))
  end
end
