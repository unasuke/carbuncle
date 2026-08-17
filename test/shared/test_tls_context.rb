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

  # === ALPN (ADR-055) ====================================================
  #
  # DoT and DoH advertise different protocol sets from the same certificate, so
  # the selection callback is parameterised and the two contexts must not be
  # shared.

  def alpn_pick(ctx, offered)
    ctx.alpn_select_cb.call(offered)
  end

  def test_server_context_defaults_to_dot_alpn
    TlsFixtures.with_cert_files(@fix) do |cert_path, key_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path)
      assert_equal "dot", alpn_pick(ctx, ["dot"])
      assert_equal "dot", alpn_pick(ctx, ["h2", "dot"])
    end
  end

  def test_server_context_can_advertise_http_protocols
    TlsFixtures.with_cert_files(@fix) do |cert_path, key_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path,
        alpn_protocols: ["h2", "http/1.1"])
      assert_equal "h2", alpn_pick(ctx, ["h2", "http/1.1"])
      assert_equal "http/1.1", alpn_pick(ctx, ["http/1.1"])
      # Our preference order wins, not the client's.
      assert_equal "h2", alpn_pick(ctx, ["http/1.1", "h2"])
    end
  end

  def test_server_context_falls_back_when_no_protocol_matches
    # ALPN is optional for DoT (RFC 7858 does not mandate it); refusing the
    # handshake on a mismatch would be a regression.
    TlsFixtures.with_cert_files(@fix) do |cert_path, key_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path)
      assert_equal "h2", alpn_pick(ctx, ["h2"])
    end
  end

  # === certificate chain (root -> intermediate -> leaf) ==================
  #
  # `tailscale cert` / certbot write a full chain into one PEM file, but
  # OpenSSL::X509::Certificate.new reads only the first block. Presenting a bare
  # leaf makes every verifying client fail with "unable to verify the first
  # certificate" — observed against the production DoT listener, where
  # systemd-resolved aborted mid-handshake (the server saw ECONNRESET in
  # SSL_accept) while non-verifying kdig was perfectly happy.

  # leaf-only cert file + separate chain file + root, for the split layout.
  def with_split_chain_files(chain)
    require "tempfile"
    cert_f = Tempfile.new(["leaf-cert", ".pem"])
    key_f = Tempfile.new(["leaf-key", ".pem"])
    chain_f = Tempfile.new(["inter-chain", ".pem"])
    root_f = Tempfile.new(["chain-root", ".pem"])
    cert_f.write(chain[:leaf_only_pem])
    cert_f.flush
    key_f.write(chain[:key_pem])
    key_f.flush
    # chain_pem is leaf + intermediate; the intermediates alone are the tail.
    chain_f.write(chain[:chain_pem].sub(chain[:leaf_only_pem], ""))
    chain_f.flush
    root_f.write(chain[:root_pem])
    root_f.flush
    yield cert_f.path, key_f.path, chain_f.path, root_f.path
  ensure
    cert_f&.close!
    key_f&.close!
    chain_f&.close!
    root_f&.close!
  end

  def with_chain_files(chain)
    require "tempfile"
    cert_f = Tempfile.new(["chain-cert", ".pem"])
    key_f = Tempfile.new(["chain-key", ".pem"])
    root_f = Tempfile.new(["chain-root", ".pem"])
    cert_f.write(chain[:chain_pem])
    cert_f.flush
    key_f.write(chain[:key_pem])
    key_f.flush
    root_f.write(chain[:root_pem])
    root_f.flush
    yield cert_f.path, key_f.path, root_f.path
  ensure
    cert_f&.close!
    key_f&.close!
    root_f&.close!
  end

  def test_server_context_loads_intermediates_into_extra_chain
    chain = TlsFixtures.ca_chain(auth_name: "chain.test")
    with_chain_files(chain) do |cert_path, key_path, _root_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path)
      assert_equal "/CN=chain.test", ctx.cert.subject.to_s, "leaf is the presented cert"
      refute_nil ctx.extra_chain_cert, "intermediates must be presented too"
      assert_equal ["/CN=Test Intermediate CA"], ctx.extra_chain_cert.map { |c| c.subject.to_s }
    end
  end

  def test_server_context_with_single_cert_has_no_extra_chain
    TlsFixtures.with_cert_files(@fix) do |cert_path, key_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path)
      assert_nil ctx.extra_chain_cert, "a lone self-signed cert needs no chain"
    end
  end

  # Split layout: leaf in cert_path, intermediates in chain_path (certbot's
  # cert.pem + chain.pem, CAs that ship the chain separately).
  def test_server_context_reads_intermediates_from_chain_path
    chain = TlsFixtures.ca_chain(auth_name: "chain.test")
    with_split_chain_files(chain) do |cert_path, key_path, chain_path, _root_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path, chain_path: chain_path)
      assert_equal "/CN=chain.test", ctx.cert.subject.to_s
      assert_equal ["/CN=Test Intermediate CA"], ctx.extra_chain_cert.map { |c| c.subject.to_s }
    end
  end

  # Pointing both keys at the same fullchain must not double the chain or
  # re-send the leaf as its own intermediate.
  def test_server_context_dedupes_when_both_paths_are_the_full_chain
    chain = TlsFixtures.ca_chain(auth_name: "chain.test")
    with_chain_files(chain) do |cert_path, key_path, _root_path|
      ctx = T.build_server_context(cert_path: cert_path, key_path: key_path, chain_path: cert_path)
      assert_equal ["/CN=Test Intermediate CA"], ctx.extra_chain_cert.map { |c| c.subject.to_s }
    end
  end

  def test_server_context_rejects_an_empty_chain_path
    chain = TlsFixtures.ca_chain(auth_name: "chain.test")
    empty = Tempfile.new(["no-chain", ".pem"])
    empty.write("\n")
    empty.flush
    with_chain_files(chain) do |cert_path, key_path, _root_path|
      assert_raises(ArgumentError) do
        T.build_server_context(cert_path: cert_path, key_path: key_path, chain_path: empty.path)
      end
    end
  ensure
    empty&.close!
  end

  def test_server_context_rejects_a_file_with_no_certificate
    require "tempfile"
    empty = Tempfile.new(["no-cert", ".pem"])
    empty.write("# nothing here\n")
    empty.flush
    TlsFixtures.with_cert_files(@fix) do |_cert_path, key_path|
      assert_raises(ArgumentError) do
        T.build_server_context(cert_path: empty.path, key_path: key_path)
      end
    end
  ensure
    empty&.close!
  end

  # The decisive one: the client trusts ONLY the root, so the handshake can
  # complete only when the server sends the intermediate as well.
  def test_e2e_client_trusting_root_verifies_served_chain
    chain = TlsFixtures.ca_chain(auth_name: "chain.test")
    with_chain_files(chain) do |cert_path, key_path, root_path|
      srv_ctx = T.build_server_context(cert_path: cert_path, key_path: key_path)
      server = TCPServer.new("127.0.0.1", 0)
      port = server.addr[1]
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

      ctx = T.build_client_context(profile: :strict, auth_name: "chain.test", spki_pins: [], ca_file: root_path)
      sock = TCPSocket.new("127.0.0.1", port)
      ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
      ssl.sync_close = true
      ssl.hostname = "chain.test"
      begin
        ssl.connect
        T.verify_peer!(ssl, profile: :strict, auth_name: "chain.test", spki_pins: [])
        ssl.write("hi\n")
        assert_equal "ok", ssl.gets
      ensure
        begin
          ssl.close
        rescue
          nil
        end
        server.close
        th.kill
      end
    end
  end
end
