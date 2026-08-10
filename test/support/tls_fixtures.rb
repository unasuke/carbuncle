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

  # A real PKI shape: root CA -> intermediate CA -> leaf. The leaf alone is NOT
  # verifiable against the root, so a client trusting only :root_pem can
  # complete the handshake only if the server presents the intermediate too.
  # This is what `tailscale cert` / certbot fullchain files look like and what a
  # single self-signed cert can never exercise.
  #
  # @return [Hash] :chain_pem (leaf + intermediate, server's cert_path),
  #   :key_pem (leaf key), :root_pem (client's ca_file), :leaf_only_pem,
  #   :auth_name
  def ca_chain(auth_name: "dot.test")
    root_key = OpenSSL::PKey::RSA.generate(2048)
    root = issue(subject: "/CN=Test Root CA", key: root_key, ca: true)

    inter_key = OpenSSL::PKey::RSA.generate(2048)
    inter = issue(subject: "/CN=Test Intermediate CA", key: inter_key, ca: true,
      issuer_cert: root, issuer_key: root_key, serial: 2)

    leaf_key = OpenSSL::PKey::RSA.generate(2048)
    leaf = issue(subject: "/CN=#{auth_name}", key: leaf_key, ca: false,
      issuer_cert: inter, issuer_key: inter_key, serial: 3, san: auth_name)

    {
      chain_pem: leaf.to_pem + inter.to_pem,
      leaf_only_pem: leaf.to_pem,
      key_pem: leaf_key.to_pem,
      root_pem: root.to_pem,
      auth_name: auth_name
    }
  end

  # Sign one certificate; self-signed when no issuer is given.
  def issue(subject:, key:, ca:, issuer_cert: nil, issuer_key: nil, serial: 1, san: nil)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = serial
    cert.subject = OpenSSL::X509::Name.parse(subject)
    cert.issuer = issuer_cert ? issuer_cert.subject : cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = issuer_cert || cert
    cert.add_extension(ef.create_extension("basicConstraints", ca ? "CA:TRUE" : "CA:FALSE", true))
    cert.add_extension(ef.create_extension("subjectAltName", "DNS:#{san}")) if san
    cert.sign(issuer_key || key, OpenSSL::Digest.new("SHA256"))
    cert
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
