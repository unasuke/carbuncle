# frozen_string_literal: true

# Phase 5 DoT spike (hard gate): does OpenSSL::SSL::SSLSocket cooperate with the
# async gem's fiber scheduler?
#
#   - SSLSocket#connect_nonblock + the underlying socket's wait_readable /
#     wait_writable interleave under the reactor (the handshake yields rather
#     than blocking the whole event loop)
#   - a concurrent fiber makes progress while the TLS handshake/read is pending
#
# Run: ruby spikes/ractor_compat/scripts/openssl_ssl_fiber.rb
require "async"
require "openssl"
require "socket"

# self-signed cert/key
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

# Plain-Thread TLS echo server (the spike is about the *client* under async).
server = TCPServer.new("127.0.0.1", 0)
port = server.addr[1]
srv_ctx = OpenSSL::SSL::SSLContext.new
srv_ctx.cert = cert
srv_ctx.key = key
srv_thread = Thread.new do
  loop do
    conn = server.accept
    Thread.new(conn) do |c|
      ssl = OpenSSL::SSL::SSLSocket.new(c, srv_ctx)
      ssl.sync_close = true
      ssl.accept
      sleep 0.05 # force the client read to actually wait on the reactor
      line = ssl.gets
      ssl.write("echo:#{line}")
      ssl.close
    rescue
      nil
    end
  end
rescue
  nil
end

# connect_nonblock loop that yields to the fiber scheduler via the underlying
# socket's wait_readable / wait_writable.
def tls_connect_cooperative(host, port, store)
  sock = Socket.tcp(host, port) # async-aware connect
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.cert_store = store
  ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
  ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
  ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
  ssl.sync_close = true
  ssl.hostname = "spike.test"
  begin
    ssl.connect_nonblock
  rescue IO::WaitReadable
    sock.wait_readable
    retry
  rescue IO::WaitWritable
    sock.wait_writable
    retry
  end
  ssl
end

store = OpenSSL::X509::Store.new
store.add_cert(cert)

result = {tls: nil, interleaved: false}

Async do |task|
  ticks = 0
  ticker = task.async do
    20.times do
      sleep 0.01
      ticks += 1
    end
  end

  client = task.async do
    ssl = tls_connect_cooperative("127.0.0.1", port, store)
    ssl.write("hello\n")
    # cooperative read
    buf = nil
    begin
      buf = ssl.read_nonblock(4096)
    rescue IO::WaitReadable
      ssl.to_io.wait_readable
      retry
    end
    ssl.close
    result[:tls] = buf
    # if the handshake/read had blocked the reactor, the ticker would be at 0
    result[:interleaved] = ticks > 0
  end

  client.wait
  ticker.stop
end

puts "RUBY_VERSION=#{RUBY_VERSION} OpenSSL=#{OpenSSL::VERSION}"
puts "[tls_read_under_async] #{result[:tls].inspect}"
puts "[ticker_interleaved_during_tls] #{result[:interleaved]}"
ensure_ok = result[:tls].to_s.start_with?("echo:hello") && result[:interleaved]
puts "[verdict] #{ensure_ok ? "ok" : "FAILED"}"
server.close
srv_thread.kill
