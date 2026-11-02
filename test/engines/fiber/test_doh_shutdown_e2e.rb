# frozen_string_literal: true

ENV["CONSOLE_LEVEL"] ||= "fatal"

require "test_helper"
require "tls_fixtures"
require "tempfile"
require "socket"

# Phase 6 spec C-2 (R-27): with listen.doh configured, Engine#stop must end
# Engine#start. The DoH accept loop used to ignore #stopped?, and its socket is
# bound by async-http rather than kept in @sockets, so nothing closed it and
# the reactor never returned.
class TestFiberDohShutdownE2E < Minitest::Test
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  def setup
    @chain = TlsFixtures.ca_chain(auth_name: "doh.test")
    @cert_f = Tempfile.new(["doh-cert", ".pem"])
    @key_f = Tempfile.new(["doh-key", ".pem"])
    @cert_f.write(@chain[:chain_pem])
    @cert_f.flush
    @key_f.write(@chain[:key_pem])
    @key_f.flush
    @port = pick_port
  end

  def teardown
    @engine&.stop
    @thread&.join(3)
    [@cert_f, @key_f].each { |f| f&.close! }
  end

  def test_stop_returns_from_start_with_doh_listening
    start_engine
    @engine.stop
    assert @thread.join(2), "Engine#start did not return within 2 s of #stop with DoH listening"
    refute port_open?, "the DoH socket is still accepting after shutdown"
  end

  def test_stop_returns_with_a_doh_connection_open
    start_engine
    idle = TCPSocket.new("127.0.0.1", @port)
    @engine.stop
    assert @thread.join(2), "an open DoH connection kept Engine#start from returning"
  ensure
    begin
      idle&.close
    rescue
      nil
    end
  end

  private

  def start_engine
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :doh, host: "127.0.0.1", port: @port, path: "/dns-query",
                      tls: {cert_path: @cert_f.path, key_path: @key_f.path, chain_path: nil}}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.build(block_exact: ["blocked.example.com"]),
      root_hints: [].freeze, iterator_count: 1, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0,
      log_level: :error, control_socket: nil, engine: "fiber", doh_path: "/dns-query"
    )
    @engine = F::Engine.new(config)
    @thread = Thread.new { @engine.start }
    wait_until { port_open? }
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "timeout waiting for the DoH listener" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end

  def port_open?
    s = TCPSocket.new("127.0.0.1", @port)
    s.close
    true
  rescue
    false
  end

  def pick_port
    s = TCPServer.new("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end
end
