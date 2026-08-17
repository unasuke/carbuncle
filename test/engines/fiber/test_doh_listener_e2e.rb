# frozen_string_literal: true

# async logs accepted-then-closed sockets (our port probe) at warn, which
# drowns the test output. Must be set before async is required.
ENV["CONSOLE_LEVEL"] ||= "fatal"

require "test_helper"
require "tls_fixtures"
require "tempfile"
require "async"
require "async/http/client"
require "async/http/endpoint"
require "net/http"

# Phase 5 DoH spec §7.2 — FiberEngine DoH listener over a real TLS socket.
#
# Two client implementations on purpose: async-http (HTTP/2, the same library
# the server uses) and Net::HTTP (HTTP/1.1, an independent implementation with
# its own TLS). ADR-049/050 both shipped because the only client in the tests
# shared the server's assumptions. The chain fixture + VERIFY_PEER is the other
# half of that lesson: a self-signed leaf would not have caught ADR-050.
class TestFiberDohListenerE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber
  D = Carbuncle::Resolver::Pure::Doh

  PATH = "/dns-query"

  def setup
    @chain = TlsFixtures.ca_chain(auth_name: "doh.test")
    @cert_f = Tempfile.new(["doh-cert", ".pem"])
    @key_f = Tempfile.new(["doh-key", ".pem"])
    @root_f = Tempfile.new(["doh-root", ".pem"])
    @cert_f.write(@chain[:chain_pem])
    @cert_f.flush
    @key_f.write(@chain[:key_pem])
    @key_f.flush
    @root_f.write(@chain[:root_pem])
    @root_f.flush
    @port = pick_port
    @engine = nil
    @thread = nil
  end

  def teardown
    @engine&.stop
    @thread&.join(3)
    [@cert_f, @key_f, @root_f].each { |f| f&.close! }
  end

  def pick_port
    s = TCPServer.new("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end

  def start_engine(limits: S::LIMITS_V0, path: PATH)
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :doh, host: "127.0.0.1", port: @port, path: path,
                      tls: {cert_path: @cert_f.path, key_path: @key_f.path, chain_path: nil}}].freeze,
      limits: limits,
      initial_snapshot: P.build(block_exact: ["blocked.example.com"]),
      root_hints: [].freeze, iterator_count: 1, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0,
      log_level: :error, control_socket: nil, engine: "fiber", doh_path: path
    )
    @engine = F::Engine.new(config)
    @thread = Thread.new { @engine.start }
    wait_until { port_open? }
  end

  def wait_until(timeout: 5)
    deadline = monotonic + timeout
    until yield
      raise "timeout waiting for the DoH listener" if monotonic > deadline
      sleep 0.05
    end
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def port_open?
    s = TCPSocket.new("127.0.0.1", @port)
    s.close
    true
  rescue
    false
  end

  # --- clients ----------------------------------------------------------

  # HTTP/2 via async-http, verifying the chain against the root only.
  def with_h2_client
    ctx = OpenSSL::SSL::SSLContext.new
    # The chain is still verified against the root only — that is the half of
    # ADR-050 a self-signed fixture could not test. The name is not, because we
    # dial 127.0.0.1 while the leaf's SAN is doh.test.
    ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
    ctx.verify_hostname = false
    ctx.cert_store = OpenSSL::X509::Store.new.tap { |s| s.add_file(@root_f.path) }
    ctx.alpn_protocols = ["h2"]
    endpoint = Async::HTTP::Endpoint.parse("https://127.0.0.1:#{@port}", ssl_context: ctx)
    result = nil
    Async do
      client = Async::HTTP::Client.new(endpoint)
      begin
        result = yield client
      ensure
        client.close
      end
    end.wait
    result
  end

  # protocol-http splits comma-separated headers (allow, cache-control) into an
  # array, so normalise before comparing.
  def header(resp, name)
    value = resp.headers[name]
    value.is_a?(Array) ? value.join(", ") : value
  end

  def wire_query(qname, id: 0x55AA, qtype: W::TYPE[:A])
    W.encode(WireBuilder.query(qname: qname, qtype: qtype, id: id))
  end

  def b64url(bytes)
    [bytes].pack("m0").tr("+/", "-_").delete("=")
  end

  # HTTP/1.1 via Net::HTTP — a wholly separate implementation and TLS stack.
  def net_http_post(packet, path: PATH, content_type: D::MEDIA_TYPE)
    http = Net::HTTP.new("127.0.0.1", @port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.ca_file = @root_f.path
    http.verify_hostname = false # SAN is doh.test; we dial 127.0.0.1
    http.start do |h|
      req = Net::HTTP::Post.new(path)
      req["content-type"] = content_type if content_type
      req.body = packet
      h.request(req)
    end
  end

  # --- protocol ---------------------------------------------------------

  def test_post_over_http2_returns_a_dns_message
    start_engine
    resp = with_h2_client do |client|
      client.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")])
    end
    assert_equal 200, resp.status
    assert_equal D::MEDIA_TYPE, header(resp, "content-type")
    msg = W.decode(resp.read)
    assert_equal 0x55AA, msg.header.id, "the response echoes the query id"
    assert_equal W::RCODE[:nxdomain], msg.header.rcode
  end

  def test_get_over_http2_returns_a_dns_message
    start_engine
    resp = with_h2_client do |client|
      client.get("#{PATH}?dns=#{b64url(wire_query("blocked.example.com.", id: 0x0102))}")
    end
    assert_equal 200, resp.status
    assert_equal 0x0102, W.decode(resp.read).header.id
  end

  def test_post_over_http1_1_with_an_independent_client
    start_engine
    resp = net_http_post(wire_query("blocked.example.com.", id: 0x0BEE))
    assert_equal "200", resp.code
    assert_equal D::MEDIA_TYPE, resp["content-type"]
    assert_equal 0x0BEE, W.decode(resp.body).header.id
  end

  def test_media_type_parameters_are_accepted
    start_engine
    resp = net_http_post(wire_query("blocked.example.com."),
      content_type: "#{D::MEDIA_TYPE}; charset=utf-8")
    assert_equal "200", resp.code
  end

  def test_two_queries_on_one_http2_connection
    start_engine
    ids = with_h2_client do |client|
      [0x1111, 0x2222].map do |id|
        resp = client.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.", id: id)])
        W.decode(resp.read).header.id
      end
    end
    assert_equal [0x1111, 0x2222], ids
  end

  # --- HTTP errors ------------------------------------------------------

  def test_http_errors
    start_engine
    packet = wire_query("blocked.example.com.")
    cases = with_h2_client do |client|
      {
        not_found: client.post("/wrong", {"content-type" => D::MEDIA_TYPE}, [packet]).status,
        trailing_slash: client.post("#{PATH}/", {"content-type" => D::MEDIA_TYPE}, [packet]).status,
        method: client.put(PATH, {"content-type" => D::MEDIA_TYPE}, [packet]).status,
        media_type: client.post(PATH, {"content-type" => "application/json"}, [packet]).status,
        no_dns_param: client.get(PATH).status,
        bad_base64: client.get("#{PATH}?dns=not%20base64").status,
        extra_param: client.get("#{PATH}?dns=#{b64url(packet)}&foo=1").status
      }
    end
    assert_equal 404, cases[:not_found]
    assert_equal 404, cases[:trailing_slash]
    assert_equal 405, cases[:method]
    assert_equal 415, cases[:media_type]
    assert_equal 400, cases[:no_dns_param]
    assert_equal 400, cases[:bad_base64]
    assert_equal 400, cases[:extra_param]
  end

  def test_method_not_allowed_advertises_allow
    start_engine
    resp = with_h2_client { |client| client.put(PATH, {}, []) }
    assert_equal 405, resp.status
    assert_equal "GET, POST", header(resp, "allow")
    assert_empty resp.read.to_s
  end

  def test_oversized_body_is_refused
    start_engine(limits: S::LIMITS_V0.with(doh_max_body_bytes: 32))
    resp = with_h2_client do |client|
      client.post(PATH, {"content-type" => D::MEDIA_TYPE}, ["x" * 64])
    end
    assert_equal 413, resp.status
  end

  def test_empty_post_body_is_a_bad_request
    start_engine
    resp = with_h2_client { |client| client.post(PATH, {"content-type" => D::MEDIA_TYPE}, [""]) }
    assert_equal 400, resp.status
  end

  def test_custom_path_is_honoured
    start_engine(path: "/q")
    resp = with_h2_client do |client|
      client.post("/q", {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")])
    end
    assert_equal 200, resp.status
    other = with_h2_client { |client| client.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")]).status }
    assert_equal 404, other
  end

  # --- cache-control ----------------------------------------------------

  def test_blocked_answers_are_not_cached
    start_engine
    resp = with_h2_client do |client|
      client.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")])
    end
    assert_equal "no-store", header(resp, "cache-control"),
      "a blocked answer carries an ordinary TTL, so the decision must be consulted"
  end

  # --- rate limit -------------------------------------------------------

  def test_rate_limit_returns_refused_as_http_200
    start_engine(limits: S::LIMITS_V0.with(per_client_qps: 1, per_client_burst: 1))
    statuses, rcodes = with_h2_client do |client|
      results = 4.times.map do
        client.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")])
      end
      [results.map(&:status), results.map { |r| W.decode(r.read).header.rcode }]
    end
    assert(statuses.all? { |s| s == 200 }, "rate limiting is a DNS refusal, not an HTTP error: #{statuses.inspect}")
    assert_includes rcodes, W::RCODE[:refused]
  end

  # --- connection cap ---------------------------------------------------

  def test_connection_cap_refuses_extra_connections
    start_engine(limits: S::LIMITS_V0.with(doh_max_connections: 1))
    Async do
      first = Async::HTTP::Client.new(h2_endpoint)
      begin
        resp = first.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")])
        assert_equal 200, resp.status
        resp.read

        second = Async::HTTP::Client.new(h2_endpoint)
        begin
          assert_raises(StandardError) do
            second.post(PATH, {"content-type" => D::MEDIA_TYPE}, [wire_query("blocked.example.com.")]).read
          end
        ensure
          begin
            second.close
          rescue
            nil
          end
        end
      ensure
        first.close
      end
    end.wait
  end

  def h2_endpoint
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
    ctx.alpn_protocols = ["h2"]
    Async::HTTP::Endpoint.parse("https://127.0.0.1:#{@port}", ssl_context: ctx)
  end
end
