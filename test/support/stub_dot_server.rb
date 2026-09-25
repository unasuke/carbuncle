# frozen_string_literal: true

require "openssl"
require "socket"

# Test-only stub DNS-over-TLS server (Phase 5). Binds an ephemeral port, accepts
# TLS connections (self-signed cert from TlsFixtures), reads length-framed DNS
# queries and replies with whatever the responder block returns. Handles
# multiple queries on one connection (so connection-reuse tests work). Records
# decoded queries and a handshake/connection counter for assertions.
class StubDotServer
  W = Carbuncle::Resolver::Pure::Wire

  attr_reader :port, :queries

  # @param fixture [Hash] from TlsFixtures.self_signed
  # @yieldparam query [Wire::Message] decoded client query
  # @yieldreturn [Wire::Message, nil] response (nil closes the connection)
  def initialize(fixture:, &responder)
    @ctx = OpenSSL::SSL::SSLContext.new
    @ctx.cert = fixture[:cert]
    @ctx.key = fixture[:key]
    @responder = responder
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @queries = []
    @connections = 0
    @live = []
    @mutex = Mutex.new
    @thread = Thread.new { serve_loop }
  end

  def connection_count
    @mutex.synchronize { @connections }
  end

  # Close every connection the server holds open, as a server does when it
  # drops idle clients. The client's pooled connection then reads EOF.
  def close_connections
    live = @mutex.synchronize { @live.dup.tap { @live.clear } }
    live.each do |ssl|
      ssl.close
    rescue
      nil
    end
  end

  def stop
    @server.close
  rescue
    nil
  ensure
    @thread&.kill
  end

  private

  def serve_loop
    loop do
      conn = @server.accept
      @mutex.synchronize { @connections += 1 }
      Thread.new(conn) { |c| handle(c) }
    end
  rescue
    nil
  end

  def handle(conn)
    ssl = OpenSSL::SSL::SSLSocket.new(conn, @ctx)
    ssl.sync_close = true
    ssl.accept
    @mutex.synchronize { @live << ssl }
    loop do
      len = read_n(ssl, 2)
      break if len.nil?
      plen = len.unpack1("n")
      body = read_n(ssl, plen)
      break if body.nil?
      query = W.decode(body)
      @mutex.synchronize { @queries << query }
      resp = @responder.call(query)
      break if resp.nil?
      bytes = W.encode(resp)
      ssl.write([bytes.bytesize].pack("n") + bytes)
    end
  rescue
    nil
  ensure
    begin
      ssl&.close
    rescue
      nil
    end
  end

  def read_n(ssl, n)
    buf = +""
    while buf.bytesize < n
      chunk = ssl.read(n - buf.bytesize)
      return nil if chunk.nil?
      buf << chunk
    end
    buf
  end
end
