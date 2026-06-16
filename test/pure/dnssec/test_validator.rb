# frozen_string_literal: true

require "test_helper"
require "openssl"

# Exercises Pure::DNSSEC.validate_rrset end-to-end: generate a keypair with
# OpenSSL, build a DNSKEY + a signed A RRset, and confirm the verifier accepts
# a good signature and rejects tampered / expired / over-budget input. Using an
# independent signer (raw OpenSSL) rather than our own code keeps the test from
# rubber-stamping a buggy verifier.
class TestDnssecValidator < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNSSEC = Carbuncle::Resolver::Pure::DNSSEC

  NOW = 1_700_000_000
  ZONE = "example.com."

  # Build [dnskey, rrsig, rrs, signed_bytes] for the given algorithm.
  def build_signed(algo, rdata_addrs: ["192.0.2.1", "192.0.2.2"])
    key, public_key = generate_key(algo)
    dnskey = D::DNSKEY.new(name: ZONE, ttl: 3600, flags: 256, protocol: 3, algorithm: algo, public_key: public_key)
    rrs = rdata_addrs.map { |ip| W::RR::A.new(name: ZONE, ttl: 300, addr: IPAddr.new(ip)) }
    rrsig = D::RRSIG.new(
      name: ZONE, ttl: 300, type_covered: W::TYPE[:A], algorithm: algo, labels: 2,
      original_ttl: 300, expiration: NOW + 86_400, inception: NOW - 86_400,
      key_tag: D.key_tag(dnskey), signer_name: ZONE, signature: "".b
    )
    canonical = DNSSEC.rrset_canonical_bytes(rrs, rrsig)
    signed = DNSSEC.signed_data(rrsig, canonical)
    signature = sign(algo, key, signed)
    [dnskey, rrsig.with(signature: signature), rrs, canonical]
  end

  def generate_key(algo)
    case algo
    when 8, 10
      key = OpenSSL::PKey::RSA.new(2048)
      e = key.e.to_s(2)
      exp_field = (e.bytesize < 256) ? [e.bytesize].pack("C") + e : "\x00".b + [e.bytesize].pack("n") + e
      [key, exp_field + key.n.to_s(2)]
    when 13, 14
      curve = (algo == 13) ? "prime256v1" : "secp384r1"
      key = OpenSSL::PKey::EC.generate(curve)
      point = key.public_key.to_octet_string(:uncompressed) # 0x04 || X || Y
      [key, point.byteslice(1, point.bytesize - 1)]
    when 15
      key = OpenSSL::PKey.generate_key("ED25519")
      [key, key.raw_public_key]
    when 16
      key = OpenSSL::PKey.generate_key("ED448")
      [key, key.raw_public_key]
    end
  end

  def sign(algo, key, data)
    case algo
    when 8 then key.sign("SHA256", data)
    when 10 then key.sign("SHA512", data)
    when 13 then der_to_raw(key.sign("SHA256", data), 32)
    when 14 then der_to_raw(key.sign("SHA384", data), 48)
    when 15, 16 then key.sign(nil, data)
    end
  end

  # OpenSSL EC#sign emits ASN.1 DER; DNSSEC wants fixed-width r||s.
  def der_to_raw(der, half)
    asn1 = OpenSSL::ASN1.decode(der)
    r = asn1.value[0].value.to_s(2).rjust(half, "\x00")
    s = asn1.value[1].value.to_s(2).rjust(half, "\x00")
    r + s
  end

  def algorithms
    algos = [8, 10, 13, 14, 15]
    algos << 16 if DNSSEC.algorithm_supported?(16)
    algos
  end

  def test_secure_for_each_algorithm
    algorithms.each do |algo|
      dnskey, rrsig, _rrs, canonical = build_signed(algo)
      assert_equal [:secure], DNSSEC.validate_rrset(canonical, rrsig, [dnskey], NOW),
        "algorithm #{algo} should verify secure"
    end
  end

  def test_tampered_signature_is_bogus
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    bad = rrsig.with(signature: flip_last_bit(rrsig.signature))
    assert_equal [:bogus, :signature_invalid], DNSSEC.validate_rrset(canonical, bad, [dnskey], NOW)
  end

  def test_tampered_rrset_is_bogus
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    tampered = canonical.dup
    tampered.setbyte(tampered.bytesize - 1, tampered.getbyte(tampered.bytesize - 1) ^ 0x01)
    assert_equal [:bogus, :signature_invalid], DNSSEC.validate_rrset(tampered, rrsig, [dnskey], NOW)
  end

  def test_expired_signature
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    assert_equal [:bogus, :signature_expired], DNSSEC.validate_rrset(canonical, rrsig, [dnskey], NOW + 200_000)
  end

  def test_not_yet_valid_signature
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    assert_equal [:bogus, :signature_not_yet_valid], DNSSEC.validate_rrset(canonical, rrsig, [dnskey], NOW - 200_000)
  end

  def test_no_matching_key
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    wrong = rrsig.with(key_tag: (rrsig.key_tag + 1) & 0xFFFF)
    assert_equal [:bogus, :no_matching_key], DNSSEC.validate_rrset(canonical, wrong, [dnskey], NOW)
  end

  def test_sig_verify_budget_exhaustion
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    limits = Carbuncle::Resolver::Shared::LIMITS_V0.with(dnssec_max_sig_verify: 0)
    budget = DNSSEC::Budget.new(limits)
    assert_equal [:bogus, :sig_verify_exceeded],
      DNSSEC.validate_rrset(canonical, rrsig, [dnskey], NOW, limits: limits, budget: budget)
  end

  def test_key_try_limit
    # KeyTrap: many candidate keys sharing the RRSIG's key tag force repeated
    # verification. Duplicate the real key so all pass the tag filter, but feed a
    # tampered RRset so none verify — the cap must trip before exhausting them.
    dnskey, rrsig, _rrs, canonical = build_signed(13)
    tampered = canonical.dup
    tampered.setbyte(tampered.bytesize - 1, tampered.getbyte(tampered.bytesize - 1) ^ 0x01)
    limits = Carbuncle::Resolver::Shared::LIMITS_V0.with(dnssec_max_key_try: 2)
    set = Array.new(5) { dnskey }
    assert_equal [:bogus, :key_try_exceeded], DNSSEC.validate_rrset(tampered, rrsig, set, NOW, limits: limits)
  end

  def flip_last_bit(bytes)
    out = bytes.dup
    out.setbyte(out.bytesize - 1, out.getbyte(out.bytesize - 1) ^ 0x01)
    out
  end

  def test_ds_matches
    dnskey, = build_signed(13)
    ds_digest = DNSSEC.ds_digest(dnskey, 2)
    ds = D::DS.new(name: ZONE, ttl: 3600, key_tag: D.key_tag(dnskey), algorithm: 13, digest_type: 2, digest: ds_digest)
    assert DNSSEC.ds_matches?(ds, dnskey)
    bad = ds.with(digest: flip_last_bit(ds_digest))
    refute DNSSEC.ds_matches?(bad, dnskey)
  end
end
