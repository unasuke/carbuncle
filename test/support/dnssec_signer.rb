# frozen_string_literal: true

require "openssl"

# Test-only helper that builds a small signed DNSSEC hierarchy with real
# OpenSSL keys (ECDSA P-256, algorithm 13). Used by the Chain integration tests
# to feed validate_rrset / the chain-of-trust state machine with genuine
# signatures rather than self-referential fixtures.
class DnssecSigner
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNSSEC = Carbuncle::Resolver::Pure::DNSSEC

  ALGO = 13

  # A signed zone: KSK signs the apex DNSKEY RRset, ZSK signs everything else.
  # Pass `now:` (default NOW = 2023-11-14) when test signatures need to be valid
  # at real wall-clock time, e.g. for E2E tests that go through the chain
  # validator which checks RRSIG inception/expiration against the real clock.
  class Zone
    attr_reader :name, :ksk_dnskey, :zsk_dnskey, :dnskey_rrset

    def initialize(name, now: NOW)
      @name = name
      @now = now
      @ksk_priv = OpenSSL::PKey::EC.generate("prime256v1")
      @zsk_priv = OpenSSL::PKey::EC.generate("prime256v1")
      @ksk_dnskey = DnssecSigner.dnskey(name, 257, @ksk_priv)
      @zsk_dnskey = DnssecSigner.dnskey(name, 256, @zsk_priv)
      @dnskey_rrset = build_dnskey_rrset
    end

    def dnskeys = [@ksk_dnskey, @zsk_dnskey]

    # Apex DNSKEY RRset signed by the KSK.
    def build_dnskey_rrset
      rrs = dnskeys
      rrsig = DnssecSigner.sign(rrs, W::TYPE[:DNSKEY], @name, @ksk_priv, @ksk_dnskey, now: @now)
      Carbuncle::Resolver::Pure::DNSSEC::Chain::RRSet.new(owner: @name, type: W::TYPE[:DNSKEY], rrs: rrs.freeze, rrsigs: [rrsig].freeze)
    end

    # Sign an arbitrary RRset with the ZSK.
    def sign_rrset(owner, type, rrs, now: @now)
      rrsig = DnssecSigner.sign(rrs, type, @name, @zsk_priv, @zsk_dnskey, now: now)
      Carbuncle::Resolver::Pure::DNSSEC::Chain::RRSet.new(owner: owner, type: type, rrs: rrs.freeze, rrsigs: [rrsig].freeze)
    end

    # Sign raw RRs and return just the RRSIG. Used by test harnesses that put
    # raw RRs (rather than Chain::RRSet) into StubAuthoritative zones.
    def zsk_sign(type_covered, rrs, now: @now)
      DnssecSigner.sign(rrs, type_covered, @name, @zsk_priv, @zsk_dnskey, now: now)
    end

    def ksk_sign(type_covered, rrs, now: @now)
      DnssecSigner.sign(rrs, type_covered, @name, @ksk_priv, @ksk_dnskey, now: now)
    end

    # DS record (SHA-256) for this zone's KSK, to be published in the parent.
    def ds(digest_type: 2)
      digest = DNSSEC.ds_digest(@ksk_dnskey, digest_type)
      D::DS.new(name: @name, ttl: 3600, key_tag: D.key_tag(@ksk_dnskey), algorithm: ALGO, digest_type: digest_type, digest: digest)
    end

    # Presentation-format DNSKEY (KSK) suitable for writing to a tempfile and
    # loading via Pure::DNSSEC::TrustAnchor.load_file in FiberEngine /
    # SyncDriver tests that read trust_anchor from a path.
    def trust_anchor_presentation
      require "base64"
      b64 = Base64.strict_encode64(@ksk_dnskey.public_key)
      "#{@name} 3600 IN DNSKEY #{@ksk_dnskey.flags} #{@ksk_dnskey.protocol} #{@ksk_dnskey.algorithm} #{b64}\n"
    end
  end

  NOW = 1_700_000_000

  def self.dnskey(name, flags, priv)
    point = priv.public_key.to_octet_string(:uncompressed)
    D::DNSKEY.new(name: name, ttl: 3600, flags: flags, protocol: 3, algorithm: ALGO, public_key: point.byteslice(1, point.bytesize - 1))
  end

  def self.sign(rrs, type_covered, signer, priv, signing_dnskey, now: NOW)
    rrsig = D::RRSIG.new(
      name: rrs.first.name, ttl: 300, type_covered: type_covered, algorithm: ALGO,
      labels: label_count(rrs.first.name), original_ttl: 300,
      expiration: now + 86_400, inception: now - 86_400,
      key_tag: D.key_tag(signing_dnskey), signer_name: signer, signature: "".b
    )
    canonical = DNSSEC.rrset_canonical_bytes(rrs, rrsig)
    signed = DNSSEC.signed_data(rrsig, canonical)
    der = priv.sign("SHA256", signed)
    rrsig.with(signature: der_to_raw(der, 32))
  end

  def self.label_count(name)
    return 0 if name == "."
    name.delete_suffix(".").split(".").length
  end

  def self.der_to_raw(der, half)
    asn1 = OpenSSL::ASN1.decode(der)
    r = asn1.value[0].value.to_s(2).rjust(half, "\x00")
    s = asn1.value[1].value.to_s(2).rjust(half, "\x00")
    r + s
  end
end
