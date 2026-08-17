# frozen_string_literal: true

require "openssl"

module Carbuncle
  module Resolver
    module Shared
      # Phase 5 DoT (ADR-045/046/047). Engine-agnostic TLS context factory and
      # peer authentication for DNS-over-TLS, both upstream (client) and inbound
      # (server). Contexts must be built inside the right isolation context
      # (inside the Ractor block for the RactorEngine, in the Engine for the
      # FiberEngine) — these are plain factory methods with no shared state.
      #
      # Authentication profiles (RFC 7858 §4.2):
      #   strict + auth_name only  -> PKIX chain (VERIFY_PEER) + hostname match
      #   strict + spki_pins only  -> SPKI pin match (chain not required)
      #   strict + both            -> AND (chain + hostname AND pin)
      #   opportunistic            -> encrypt only, no verification
      module Tls
        module_function

        # Build a client SSLContext for an upstream forwarder. Post-handshake
        # checks (hostname / SPKI pin) are done by #verify_peer! — the SNI name
        # is set on the SSLSocket by the caller.
        #
        # @param profile [Symbol] :strict | :opportunistic
        # @param auth_name [String, nil]
        # @param spki_pins [Array<String>] base64 SHA-256 SubjectPublicKeyInfo pins
        # @param ca_file [String, nil] override CA bundle (else system default)
        # @return [OpenSSL::SSL::SSLContext]
        def build_client_context(profile:, auth_name: nil, spki_pins: [], ca_file: nil)
          ctx = OpenSSL::SSL::SSLContext.new
          ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
          disable_renegotiation(ctx)
          ctx.alpn_protocols = ["dot"]

          # PKIX chain is enforced during the handshake only when we have a name
          # to verify against. Pin-only strict and opportunistic skip the chain
          # (pin is checked post-handshake; opportunistic checks nothing).
          if profile == :strict && auth_name && !auth_name.empty?
            ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
            ctx.cert_store = build_cert_store(ca_file)
          else
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
          end
          ctx
        end

        # Build a server SSLContext for an inbound TLS listener (DoT or DoH).
        #
        # The server must present its intermediates: a client is not obliged to
        # go find them (RFC 8446 §4.4.2). Both layouts an operator is likely to
        # have are accepted:
        #
        #   * cert_path is a full chain (leaf first, then intermediates) —
        #     `tailscale cert`, certbot's fullchain.pem, most ACME clients.
        #     OpenSSL::X509::Certificate.new reads only the FIRST PEM block, so
        #     the rest are collected here explicitly.
        #   * chain_path holds the intermediates separately — certbot's
        #     cert.pem + chain.pem split, CAs that ship the chain apart.
        #
        # Both may be set; the results are concatenated. Duplicates (and the
        # leaf reappearing in chain_path) are dropped so pointing both keys at
        # the same fullchain file cannot produce a doubled chain.
        # `alpn_protocols` is what this listener advertises, most-preferred
        # first: ["dot"] for DoT, ["h2", "http/1.1"] for DoH (ADR-055). It has
        # to be per-transport, so a single memoised context cannot be shared
        # between the two — the wrong ALPN set would break one of them.
        #
        # @return [OpenSSL::SSL::SSLContext]
        def build_server_context(cert_path:, key_path:, chain_path: nil, alpn_protocols: ["dot"])
          ctx = OpenSSL::SSL::SSLContext.new
          ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
          disable_renegotiation(ctx)
          certs = pem_chain(File.read(cert_path))
          raise ArgumentError, "no certificate found in #{cert_path}" if certs.empty?
          leaf = certs.first
          chain = certs.drop(1)
          if chain_path && !chain_path.empty?
            extra = pem_chain(File.read(chain_path))
            raise ArgumentError, "no certificate found in #{chain_path}" if extra.empty?
            chain += extra
          end
          chain = dedupe_chain(chain, leaf)
          ctx.cert = leaf
          ctx.extra_chain_cert = chain unless chain.empty?
          ctx.key = OpenSSL::PKey.read(File.read(key_path))
          # Pick our most-preferred protocol that the client also offered. No
          # intersection still selects something rather than aborting: ALPN is
          # optional for DoT (RFC 7858 §3.1 does not require it), and failing
          # the handshake over it would be a regression.
          ctx.alpn_select_cb = lambda do |protocols|
            (alpn_protocols & protocols).first || protocols.first
          end
          ctx
        end

        # Verify the upstream peer after a successful handshake. Raises
        # OpenSSL::SSL::SSLError on mismatch so the caller treats the forwarder as
        # failed (-> next forwarder). No-op for the opportunistic profile.
        #
        # @param ssl [OpenSSL::SSL::SSLSocket]
        def verify_peer!(ssl, profile:, auth_name: nil, spki_pins: [])
          return if profile == :opportunistic
          peer = ssl.peer_cert
          raise OpenSSL::SSL::SSLError, "no peer certificate" if peer.nil?

          if auth_name && !auth_name.empty?
            unless OpenSSL::SSL.verify_certificate_identity(peer, auth_name)
              raise OpenSSL::SSL::SSLError, "hostname mismatch for #{auth_name}"
            end
          end
          if spki_pins && !spki_pins.empty?
            unless verify_spki(peer, spki_pins)
              raise OpenSSL::SSL::SSLError, "SPKI pin mismatch"
            end
          end
          nil
        end

        # True when the peer cert's SubjectPublicKeyInfo SHA-256 (base64) is one
        # of the configured pins. NOTE: use OpenSSL::Digest.new("SHA256") rather
        # than OpenSSL::Digest::SHA256 — the latter is defined with a non-shareable
        # Proc and raises inside a non-main Ractor (the RactorEngine Iterators).
        def verify_spki(peer_cert, pins)
          digest = OpenSSL::Digest.new("SHA256").digest(peer_cert.public_key.to_der)
          b64 = [digest].pack("m0")
          pins.include?(b64)
        end

        # Every PEM certificate in `pem`, in file order. OpenSSL has no
        # multi-certificate parser for PEM text, so the blocks are split out
        # first; anything that is not a certificate (a key in the same file,
        # comments certbot writes) is ignored by the scan.
        def pem_chain(pem)
          pem.scan(/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/m)
            .map { |block| OpenSSL::X509::Certificate.new(block) }
        end

        # Chain order preserved, the leaf and any repeats removed.
        def dedupe_chain(certs, leaf)
          seen = [leaf.to_der]
          certs.each_with_object([]) do |cert, kept|
            der = cert.to_der
            next if seen.include?(der)
            seen << der
            kept << cert
          end
        end

        def build_cert_store(ca_file)
          store = OpenSSL::X509::Store.new
          if ca_file && !ca_file.empty?
            store.add_file(ca_file)
          else
            store.set_default_paths
          end
          store
        end

        def disable_renegotiation(ctx)
          return unless defined?(OpenSSL::SSL::OP_NO_RENEGOTIATION)
          ctx.options |= OpenSSL::SSL::OP_NO_RENEGOTIATION
        end
      end
    end
  end
end
