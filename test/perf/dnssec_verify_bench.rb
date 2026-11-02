# frozen_string_literal: true

# Phase 6 spec B-8: how long does one signature verification hold the
# FiberEngine's reactor? Not part of `rake`; run by hand on the machine you
# care about and record the numbers in the spec's Updates:
#
#   bundle exec ruby -Ilib -Itest/support test/perf/dnssec_verify_bench.rb
#
# The worst case the limits allow is an RSA key at dnssec_max_rsa_bits (4096)
# with a large public exponent; OpenSSL refuses exponents over 64 bits for
# moduli above 3072 bits.

require "carbuncle"
require "openssl"
require "dnssec_signer"

W = Carbuncle::Resolver::Pure::Wire
D = W::DnssecRR
DNSSEC = Carbuncle::Resolver::Pure::DNSSEC
LIMITS = Carbuncle::Resolver::Shared::LIMITS_V0.with(dnssec_max_sig_verify: 1_000_000)
NOW = DnssecSigner::NOW
RUNS = Integer(ENV.fetch("RUNS", "1000"))

def rsa_case(bits, exponent)
  rsa = OpenSSL::PKey::RSA.generate(bits, exponent)
  e = rsa.e.to_s(2)
  pub = ((e.bytesize < 256) ? [e.bytesize].pack("C") : [0, e.bytesize].pack("Cn")) + e + rsa.n.to_s(2)
  key = D::DNSKEY.new(name: "example.", ttl: 3600, flags: 256, protocol: 3, algorithm: 8, public_key: pub)
  rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.1"))]
  rrsig = D::RRSIG.new(name: "www.example.", ttl: 300, type_covered: W::TYPE[:A], algorithm: 8, labels: 2,
    original_ttl: 300, expiration: NOW + 86_400, inception: NOW - 86_400, key_tag: D.key_tag(key),
    signer_name: "example.", signature: "".b)
  canonical = DNSSEC.rrset_canonical_bytes(rrs, rrsig)
  rrsig = rrsig.with(signature: rsa.sign("SHA256", DNSSEC.signed_data(rrsig, canonical)))
  [canonical, rrsig, [key]]
end

def ecdsa_case
  zone = DnssecSigner::Zone.new("example.")
  rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.1"))]
  rrset = zone.sign_rrset("www.example.", W::TYPE[:A], rrs)
  rrsig = rrset.rrsigs.first
  [DNSSEC.rrset_canonical_bytes(rrs, rrsig), rrsig, zone.dnskeys]
end

def measure(label, (canonical, rrsig, keys))
  raise "#{label}: does not verify" unless DNSSEC.validate_rrset(canonical, rrsig, keys, NOW, limits: LIMITS) == [:secure]
  times = Array.new(RUNS) do
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    DNSSEC.validate_rrset(canonical, rrsig, keys, NOW, limits: LIMITS)
    (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000.0
  end.sort
  p50 = times[times.length / 2]
  p99 = times[(times.length * 0.99).floor - 1]
  printf("%-34s p50 %7.3f ms  p99 %7.3f ms  max %7.3f ms\n", label, p50, p99, times.last)
end

measure("ECDSA P-256", ecdsa_case)
measure("RSA-2048, e=65537", rsa_case(2048, 65_537))
measure("RSA-4096, e=65537", rsa_case(4096, 65_537))
measure("RSA-4096, e=2^64-59 (worst)", rsa_case(4096, 2**64 - 59))
