# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"

# The Validator Pool runs Pure::DNSSEC.validate_rrset on a worker Ractor for
# time isolation (design doc §9.3.6). This confirms the real-validation
# protocol: [:validate_rrset, ...] -> [:secure] | [:bogus, reason].
class TestRactorValidatorPool < Minitest::Test
  DNS = Carbuncle::Resolver::Pure::DNSSEC
  VP = Carbuncle::Resolver::Engines::Ractor::ValidatorPool
  W = Carbuncle::Resolver::Pure::Wire

  def signed_a_rrset
    now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
    zone = DnssecSigner::Zone.new("example.")
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.7"))]
    rrset = zone.sign_rrset("www.example.", W::TYPE[:A], rrs, now: now)
    canonical = DNS.rrset_canonical_bytes(rrset.rrs, rrset.rrsigs.first)
    [canonical, rrset.rrsigs.first, [zone.zsk_dnskey]]
  end

  def round_trip(canonical, rrsig, keys)
    pool = VP.spawn(count: 1)
    begin
      v = pool.pick
      v << [:validate_rrset, canonical, rrsig, keys, ::Ractor.current]
      ::Ractor.receive
    ensure
      pool.stop
    end
  end

  def test_secure_signature
    canonical, rrsig, keys = signed_a_rrset
    assert_equal [:secure], round_trip(canonical, rrsig, keys)
  end

  def test_bogus_on_tamper
    canonical, rrsig, keys = signed_a_rrset
    tampered = canonical.dup
    tampered.setbyte(tampered.bytesize - 1, tampered.getbyte(tampered.bytesize - 1) ^ 0x01)
    reply = round_trip(tampered, rrsig, keys)
    assert_equal :bogus, reply.first
  end
end
