# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"

# Phase 5 DoT (ADR-045/046). Shared::Tls context factory + peer authentication.
class TestTlsContext < Minitest::Test
  T = Carbuncle::Resolver::Shared::Tls

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
  end

  def test_client_context_builds_with_alpn
    # SSLContext exposes no min_version reader; the setter is exercised by the
    # e2e handshake tests below. Here we just confirm the context builds and
    # advertises ALPN "dot".
    ctx = T.build_client_context(profile: :strict, auth_name: "dot.test", spki_pins: [], ca_file: nil)
    assert_kind_of OpenSSL::SSL::SSLContext, ctx
    assert_equal ["dot"], ctx.alpn_protocols
  end

  def test_strict_with_auth_name_verifies_peer
    ctx = T.build_client_context(profile: :strict, auth_name: "dot.test", spki_pins: [], ca_file: nil)
    assert_equal OpenSSL::SSL::VERIFY_PEER, ctx.verify_mode
  end

  def test_pin_only_skips_chain_verify
    ctx = T.build_client_context(profile: :strict, auth_name: nil, spki_pins: [@fix[:spki_pin]], ca_file: nil)
    assert_equal OpenSSL::SSL::VERIFY_NONE, ctx.verify_mode, "pin-only does not require PKIX chain"
  end

  def test_opportunistic_no_verify
    ctx = T.build_client_context(profile: :opportunistic, auth_name: "dot.test", spki_pins: [], ca_file: nil)
    assert_equal OpenSSL::SSL::VERIFY_NONE, ctx.verify_mode
  end

  def test_verify_spki_accepts_matching_pin
    assert T.verify_spki(@fix[:cert], [@fix[:spki_pin]])
  end

  def test_verify_spki_rejects_wrong_pin
    other = TlsFixtures.self_signed(auth_name: "other.test")
    refute T.verify_spki(@fix[:cert], [other[:spki_pin]])
  end

  def test_verify_peer_opportunistic_is_noop
    # opportunistic returns without inspecting the (here nil) ssl
    assert_nil T.verify_peer!(nil, profile: :opportunistic, auth_name: "dot.test", spki_pins: [])
  end

  def test_server_context_loads_cert_key
    TlsFixtures.with_cert_files(@fix) do |cert_path, key_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path)
      assert_kind_of OpenSSL::X509::Certificate, ctx.cert
      assert_kind_of OpenSSL::PKey::PKey, ctx.key
    end
  end

  # End-to-end: a real TLS handshake against an in-memory self-signed server,
  # exercising verify_peer! for each profile combination.
  def with_tls_server(fixture)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    srv_ctx = OpenSSL::SSL::SSLContext.new
    srv_ctx.cert = fixture[:cert]
    srv_ctx.key = fixture[:key]
    th = Thread.new do
      conn = server.accept
      ssl = OpenSSL::SSL::SSLSocket.new(conn, srv_ctx)
      ssl.sync_close = true
      begin
        ssl.accept
        ssl.gets
        ssl.write("ok")
      ensure
        ssl.close
      end
    rescue
      nil
    end
    yield port
  ensure
    server&.close
    th&.kill
  end

  def connect(port, profile:, auth_name:, spki_pins:)
    ctx = T.build_client_context(profile: profile, auth_name: auth_name, spki_pins: spki_pins, ca_file: nil)
    sock = TCPSocket.new("127.0.0.1", port)
    ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
    ssl.sync_close = true
    ssl.hostname = auth_name if auth_name
    ssl.connect
    T.verify_peer!(ssl, profile: profile, auth_name: auth_name, spki_pins: spki_pins)
    ssl.write("hi\n")
    ssl.gets
  ensure
    ssl&.close
  end

  def test_e2e_pin_only_handshake_succeeds
    with_tls_server(@fix) do |port|
      assert_equal "ok", connect(port, profile: :strict, auth_name: nil, spki_pins: [@fix[:spki_pin]])
    end
  end

  def test_e2e_wrong_pin_rejected
    with_tls_server(@fix) do |port|
      other = TlsFixtures.self_signed(auth_name: "other.test")
      assert_raises(OpenSSL::SSL::SSLError) do
        connect(port, profile: :strict, auth_name: nil, spki_pins: [other[:spki_pin]])
      end
    end
  end

  def test_e2e_opportunistic_handshake_succeeds
    with_tls_server(@fix) do |port|
      assert_equal "ok", connect(port, profile: :opportunistic, auth_name: nil, spki_pins: [])
    end
  end
end
