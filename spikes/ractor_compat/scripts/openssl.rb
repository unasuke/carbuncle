# frozen_string_literal: true

# S2: OpenSSL::PKey 系 (EC/RSA/Ed25519) を Ractor 内で生成・署名できるか
require "openssl"

def take(r)
  r.respond_to?(:value) ? r.value : r.take
end

results = {}

# ECDSA P-256
begin
  r = Ractor.new do
    pkey = OpenSSL::PKey::EC.generate("prime256v1")
    digest = OpenSSL::Digest.new("SHA256")
    sig = pkey.sign(digest, "hello")
    OpenSSL::PKey::EC.new(pkey.public_to_pem).verify(digest, sig, "hello")
  end
  results[:ecdsa_p256] = "ok: #{take(r)}"
rescue => e
  results[:ecdsa_p256] = "FAILED: #{e.class}: #{e.message}"
end

# RSA 2048
begin
  r = Ractor.new do
    pkey = OpenSSL::PKey::RSA.generate(2048)
    digest = OpenSSL::Digest.new("SHA256")
    sig = pkey.sign(digest, "hello")
    OpenSSL::PKey::RSA.new(pkey.public_to_pem).verify(digest, sig, "hello")
  end
  results[:rsa_2048] = "ok: #{take(r)}"
rescue => e
  results[:rsa_2048] = "FAILED: #{e.class}: #{e.message}"
end

# Ed25519
begin
  r = Ractor.new do
    pkey = OpenSSL::PKey.generate_key("ED25519")
    sig = pkey.sign(nil, "hello")
    OpenSSL::PKey.read(pkey.public_to_pem).verify(nil, sig, "hello")
  end
  results[:ed25519] = "ok: #{take(r)}"
rescue => e
  results[:ed25519] = "FAILED: #{e.class}: #{e.message}"
end

results.each { |k, v| puts "[#{k}] #{v}" }
