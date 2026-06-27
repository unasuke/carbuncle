# frozen_string_literal: true

require "openssl"

# Test-only helpers for DoT (Phase 5). Generates a self-signed cert/key in
# memory each run (no on-disk secrets), and exposes matching server/client
# SSLContexts plus the SPKI pin so forwarding/listener tests can exercise the
# real TLS stack without committing certificates.
module TlsFixtures
  module_function

  # @return [Hash] :cert (X509::Certificate), :key (PKey), :cert_pem, :key_pem,
  #   :spki_pin (base64 SHA-256 SPKI), :auth_name
  def self_signed(auth_name: "dot.test")
    key = OpenSSL::PKey::RSA.generate(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.parse("/CN=#{auth_name}")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("subjectAltName", "DNS:#{auth_name}"))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    {
      cert: cert,
      key: key,
      cert_pem: cert.to_pem,
      key_pem: key.to_pem,
      spki_pin: spki_pin(cert),
      auth_name: auth_name
    }
  end

  def spki_pin(cert)
    [OpenSSL::Digest::SHA256.digest(cert.public_key.to_der)].pack("m0")
  end

  # Write cert/key PEMs to temp files and yield their paths (for config / server
  # context tests that take file paths). Cleans up afterwards.
  def with_cert_files(fixture)
    require "tempfile"
    cert_f = Tempfile.new(["dot-cert", ".pem"])
    key_f = Tempfile.new(["dot-key", ".pem"])
    cert_f.write(fixture[:cert_pem])
    cert_f.flush
    key_f.write(fixture[:key_pem])
    key_f.flush
    yield cert_f.path, key_f.path
  ensure
    cert_f&.close!
    key_f&.close!
  end
end
