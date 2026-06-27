# frozen_string_literal: true

# Phase 5 DoT spike (hard gate): can the TLS socket layer run inside a Ractor?
#
#   (1) OpenSSL::SSL::SSLContext.new works inside a Ractor
#   (2) a self-signed SSLSocket accept (server) + connect (client) completes
#       when both endpoints run inside Ractors
#   (3) an OpenSSL::X509::Certificate object cannot be passed across a Ractor
#       boundary (so contexts must be built inside each Ractor from PEM strings)
#
# Run: ruby spikes/ractor_compat/scripts/openssl_ssl.rb
require "openssl"
require "socket"

def take(r)
  r.respond_to?(:value) ? r.value : r.take
end

results = {}

# A self-signed cert/key as PEM strings (shareable across Ractors; the
# Certificate/PKey objects themselves are rebuilt inside each Ractor).
key = OpenSSL::PKey::RSA.generate(2048)
cert = OpenSSL::X509::Certificate.new
cert.version = 2
cert.serial = 1
cert.subject = OpenSSL::X509::Name.parse("/CN=spike.test")
cert.issuer = cert.subject
cert.public_key = key.public_key
cert.not_before = Time.now - 3600
cert.not_after = Time.now + 3600
ef = OpenSSL::X509::ExtensionFactory.new
ef.subject_certificate = cert
ef.issuer_certificate = cert
cert.add_extension(ef.create_extension("subjectAltName", "DNS:spike.test"))
cert.sign(key, OpenSSL::Digest.new("SHA256"))
cert_pem = cert.to_pem.freeze
key_pem = key.to_pem.freeze

# (1) SSLContext.new inside a Ractor
begin
  r = Ractor.new do
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ctx.class.name
  end
  results[:sslcontext_in_ractor] = "ok: #{take(r)}"
rescue => e
  results[:sslcontext_in_ractor] = "FAILED: #{e.class}: #{e.message}"
end

# (2) full TLS handshake with server Ractor + client Ractor over a real TCP
# socket. The server binds an ephemeral port, reports it back, reads one
# framed line and echoes it; the client connects, writes, reads.
begin
  server = TCPServer.new("127.0.0.1", 0)
  port = server.addr[1]

  server_r = Ractor.new(server, cert_pem, key_pem) do |srv, cpem, kpem|
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert = OpenSSL::X509::Certificate.new(cpem)
    ctx.key = OpenSSL::PKey::RSA.new(kpem)
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    conn = srv.accept
    ssl = OpenSSL::SSL::SSLSocket.new(conn, ctx)
    ssl.sync_close = true
    ssl.accept
    line = ssl.gets
    ssl.write("echo:#{line}")
    ssl.close
    "server-done"
  end

  client_r = Ractor.new(port, cert_pem) do |p, cpem|
    store = OpenSSL::X509::Store.new
    store.add_cert(OpenSSL::X509::Certificate.new(cpem))
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert_store = store
    ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
    ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
    sock = TCPSocket.new("127.0.0.1", p)
    ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
    ssl.sync_close = true
    ssl.hostname = "spike.test" # SNI
    ssl.connect
    OpenSSL::SSL.verify_certificate_identity(ssl.peer_cert, "spike.test") or raise "hostname mismatch"
    ssl.write("hello\n")
    reply = ssl.gets
    ssl.close
    reply
  end

  srv_status = take(server_r)
  reply = take(client_r)
  results[:tls_handshake_ractor_to_ractor] = "ok: server=#{srv_status} reply=#{reply.inspect}"
rescue => e
  results[:tls_handshake_ractor_to_ractor] = "FAILED: #{e.class}: #{e.message}"
ensure
  begin
    server&.close
  rescue
    nil
  end
end

# (3) a Certificate object cannot cross a Ractor boundary (must use PEM)
begin
  c = OpenSSL::X509::Certificate.new(cert_pem)
  r = Ractor.new(c) { |cert_obj| cert_obj.subject.to_s }
  results[:cert_object_across_ractor] = "UNEXPECTED ok: #{take(r)} (expected to be unshareable)"
rescue => e
  results[:cert_object_across_ractor] = "expected-failure: #{e.class}: #{e.message}"
end

puts "RUBY_VERSION=#{RUBY_VERSION} OpenSSL=#{OpenSSL::VERSION} #{OpenSSL::OPENSSL_VERSION}"
results.each { |k, v| puts "[#{k}] #{v}" }
