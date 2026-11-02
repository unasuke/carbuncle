# frozen_string_literal: true

require "socket"
require "openssl"

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.3 — 1 socket 1 Ractor 直列 Listener.
        #
        # Supports UDP and TCP via `transport:` parameter. SO_REUSEPORT is
        # enabled so multiple Listener Ractors can bind the same (addr, port)
        # for throughput. Each Listener owns one client-IP TokenBucket LRU
        # (Q3, Listener-local rate limit) and a round-robin pointer over the
        # Iterator pool (Q17).
        #
        # Stop semantics (Q18 / P1-S2 fallback): the engine closes the socket
        # before sending `:stop`; the Listener's `IO.select` blocks for up to
        # 100ms, then on socket-close the recv path raises IOError which the
        # outer `begin/rescue` converts into a clean exit.
        module Listener
          def self.spawn(id:, transport:, host:, port:, iterators:, telemetry:, rate_limit_qps:, rate_limit_burst:, bucket_capacity: 10_000, query_log: :blocked_only, engine_name: Carbuncle::Resolver::Engines::Ractor::Engine::NAME, tls: nil, handshake_timeout_ms: 3000, idle_timeout_ms: 10_000, limits: Carbuncle::Resolver::Shared::LIMITS_V0)
            # Phase 5 DoT (ADR-047): for :dot listeners the TLS cert/key paths are
            # passed as shareable strings and the SSLContext is built inside the
            # Ractor (SSLContext is not Ractor-shareable).
            cert_path = tls && tls[:cert_path]
            key_path = tls && tls[:key_path]
            chain_path = tls && tls[:chain_path]
            ::Ractor.new(
              id, transport, host, port, iterators, telemetry,
              rate_limit_qps, rate_limit_burst, bucket_capacity, query_log.to_sym, engine_name,
              cert_path, key_path, chain_path, handshake_timeout_ms, idle_timeout_ms, limits,
              name: "listener-#{transport}-#{id}"
            ) do |my_id, t, addr, p, iters, tel, qps, burst, bucket_cap, qlog, eng_name, cpath, kpath, chpath, hs_timeout_ms, idle_timeout_ms, lims|
              begin
                sock = Carbuncle::Resolver::Engines::Ractor::Listener.build_socket(t, addr, p)
                dot_ctx = (t == :dot) ? Carbuncle::Resolver::Shared::Tls.build_server_context(cert_path: cpath, key_path: kpath, chain_path: chpath) : nil
              rescue => e
                warn "[listener-#{t}-#{my_id}] startup FAILED: #{e.class}: #{e.message}"
                raise
              end
              # Simple insertion-order LRU keyed by client_addr String.
              buckets = {}
              rr_counter = 0
              corr_counter = 0
              # A stream client may send many queries down one connection
              # (RFC 7766 §6.2.3, RFC 7858 §3.4) — closing after the first
              # response breaks every client that reuses connections. `live`
              # carries an accepted connection across iterations so we accept
              # once and then keep serving frames on it. It is handed back at
              # the bottom of the body only when a response was actually sent;
              # every `next` in between therefore still closes the connection.
              live = nil
              idle_s = idle_timeout_ms / 1000.0

              loop do
                conn = nil

                if live
                  # Serving an established connection: no accept, just wait for
                  # the next frame within the idle window. Note this is also why
                  # dot_max_connections needs no enforcement here (ADR-052):
                  # a worker holds at most one connection and refuses to accept
                  # while it does, so a listener's live connections are capped
                  # at workers_per_listener by construction.
                  conn = live
                  live = nil
                  begin
                    next unless Carbuncle::Resolver::Engines::Ractor::Listener.stream_readable?(conn, idle_s)
                    recv_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                    client_addr = Carbuncle::Resolver::Engines::Ractor::Listener.peer_addr(conn)
                    packet = Carbuncle::Resolver::Engines::Ractor::Listener.read_framed(conn, hs_timeout_ms)
                    next if packet.nil?
                  rescue IOError, Errno::EBADF
                    next
                  rescue => e
                    warn "[listener-#{t}-#{my_id}] stream read error: #{e.class}: #{e.message}"
                    next
                  end
                else
                  # IO.select with a short timeout so that socket close (from
                  # Engine#stop) breaks us out via IOError on the next iteration.
                  begin
                    ready, = IO.select([sock], nil, nil, 0.5)
                  rescue IOError
                    break
                  end
                  next unless ready

                  begin
                    recv_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                    if t == :udp
                      packet, from = sock.recvfrom(65535)
                      client_addr = from[3]
                    elsif t == :dot
                      # DoT (ADR-047): accept, TLS handshake (bounded by
                      # hs_timeout_ms), then read the framed query over the SSLSocket.
                      # `conn` becomes the SSLSocket so send_back / the ensure-close
                      # below treat it like the TCP stream.
                      raw, peer = sock.accept_nonblock(exception: false)
                      if raw == :wait_readable || raw.nil?
                        next
                      end
                      client_addr = peer.ip_address
                      conn = Carbuncle::Resolver::Engines::Ractor::Listener.tls_accept(raw, dot_ctx, hs_timeout_ms, tel, client_addr)
                      if conn.nil?
                        begin
                          raw.close
                        rescue
                          nil
                        end
                        next
                      end
                      packet = Carbuncle::Resolver::Engines::Ractor::Listener.read_framed(conn, hs_timeout_ms)
                      next if packet.nil?
                    else
                      conn, peer = sock.accept_nonblock(exception: false)
                      if conn == :wait_readable || conn.nil?
                        next
                      end
                      client_addr = peer.ip_address
                      packet = Carbuncle::Resolver::Engines::Ractor::Listener.read_framed(conn, hs_timeout_ms)
                      next if packet.nil?
                    end
                  rescue IOError, Errno::EBADF
                    break
                  rescue => e
                    warn "[listener-#{t}-#{my_id}] recv error: #{e.class}: #{e.message}"
                    next
                  end
                end

                # Rate limit (Q3): client_addr → TokenBucket simple LRU
                now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                bucket = buckets.delete(client_addr) || Carbuncle::Resolver::Engines::Ractor::TokenBucket.new(qps: qps, burst: burst, now: now)
                allowed = bucket.consume(now)
                buckets[client_addr] = bucket
                buckets.shift while buckets.size > bucket_cap
                unless allowed
                  tel << [:increment, :queries_rate_limited] if tel
                  Carbuncle::Resolver::Engines::Ractor::Listener.emit_query_event(
                    tel, "query.rate_limited", :info, client_addr: client_addr
                  )
                  refused_bytes = Carbuncle::Resolver::Engines::Ractor::Listener.build_refused(packet)
                  Carbuncle::Resolver::Engines::Ractor::Listener.send_back(t, sock, conn, from, refused_bytes) if refused_bytes
                  next
                end

                # Decode the query, fail-fast on malformed packets.
                begin
                  query = Carbuncle::Resolver::Pure::Wire.decode(packet)
                rescue Carbuncle::Resolver::Pure::Wire::DecodeError
                  next
                end

                # Phase 2 spec §6.2 / Q20 — query.received (debug). Fires
                # between decode and Iterator dispatch. qname is included
                # only when the listener is configured with query_log=:full
                # (§9.3.9 privacy).
                qq = query.questions.first
                if qq
                  received_payload = {
                    listener_id: my_id.to_s,
                    transport: t,
                    client_addr: client_addr,
                    qtype: qq.qtype
                  }
                  received_payload[:qname] = qq.qname if qlog == :full
                  Carbuncle::Resolver::Engines::Ractor::Listener.emit_query_event(
                    tel, "query.received", :debug, **received_payload
                  )
                end

                corr_counter += 1
                correlation_id = "#{my_id}-#{corr_counter}"
                rr_counter += 1
                iterator = iters[rr_counter % iters.size]
                iterator << Carbuncle::Resolver::Engines::Ractor::Messages::ResolveRequest.new(
                  query: query,
                  listener_id: my_id.to_s,
                  correlation_id: correlation_id
                )

                # Wait for ResolveReply (Q2: serial).
                reply = ::Ractor.receive
                if reply.respond_to?(:response_bytes)
                  # Phase 6 spec C-6 (ADR-071): only UDP is cut to the client's buffer.
                  out = reply.response_bytes
                  out = Carbuncle::Resolver::Pure::Wire.fit_udp(out, query, lims) if t == :udp
                  Carbuncle::Resolver::Engines::Ractor::Listener.send_back(t, sock, conn, from, out)
                  response_sent_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                  # Denominator-mate of listener_handshake_ok (ADR-051): counted
                  # per response actually sent over DoT, before any query_log
                  # gating below.
                  if t == :dot && tel
                    tel << [:dot_observe, (Time.now.to_f * 1000).to_i, "listener_queries"]
                  end
                  # Phase 2 spec §6.2 + plan fluffy-sniffing-candy.md — emit
                  # query.resolved / query.blocked depending on decision,
                  # then hand the row to TelemetryRactor (record_query).
                  # Order is: response -> query.* event -> record_query.
                  if tel && reply.respond_to?(:decision)
                    qq = query.questions.first
                    if qq
                      latency_ms = (response_sent_at - recv_at) * 1000.0
                      decision = reply.decision
                      if decision == "allow"
                        unless qlog == :blocked_only
                          Carbuncle::Resolver::Engines::Ractor::Listener.emit_query_event(
                            tel, "query.resolved", :info,
                            qname: qq.qname, qtype: qq.qtype,
                            decision: decision, cache: reply.cache,
                            rcode: reply.rcode, latency_ms: latency_ms
                          )
                        end
                      else
                        # block_* / refused -> query.blocked (cache and
                        # latency are intentionally omitted per spec §6.2).
                        Carbuncle::Resolver::Engines::Ractor::Listener.emit_query_event(
                          tel, "query.blocked", :info,
                          qname: qq.qname, qtype: qq.qtype,
                          decision: decision, rcode: reply.rcode
                        )
                      end

                      row = Carbuncle::Resolver::Shared::TelemetryWriter.build_query_row(
                        qname: qq.qname,
                        qtype: qq.qtype,
                        client_addr: client_addr,
                        recv_at: recv_at,
                        response_sent_at: response_sent_at,
                        reply: reply,
                        engine: eng_name
                      )
                      # DNSSEC tally observation is independent of the blocked_only
                      # skip: allow rows are dropped from queries_* but their
                      # dnssec_state must still be counted (the whole point — the
                      # protected queries are the allowed ones). ADR-041.
                      if tel && row[:dnssec_state]
                        tel << [:dnssec_observe, row[:ts], row[:dnssec_state]]
                      end
                      if qlog == :blocked_only && Carbuncle::Resolver::Shared::TelemetryWriter.skip_for_blocked_only?(row)
                        # Not in queries_*, but still one of the hour's queries (F-1).
                        cached = Carbuncle::Resolver::Shared::TelemetryDB::CACHED_VALUES.include?(row[:cache])
                        tel << [:skipped_observe, row[:ts], cached, row[:latency_ms]]
                      else
                        tel << [:record_query, row]
                      end
                    end
                  end
                  # A response went out on a stream connection: keep it for the
                  # next frame instead of closing (the `ensure` below skips a
                  # connection that has been handed back to `live`).
                  live = conn if (t == :tcp || t == :dot) && conn
                end
              ensure
                if (t == :tcp || t == :dot) && !live.equal?(conn)
                  begin
                    conn&.close
                  rescue
                    nil
                  end
                end
              end

              begin
                live&.close
              rescue
                nil
              end
              begin
                sock.close
              rescue
                nil
              end
            end
          end

          # Helpers exposed to the Ractor block via the enclosing module.
          # Because Ractor blocks cannot capture `self`, the block calls
          # `Carbuncle::Resolver::Engines::Ractor::Listener.build_socket` etc.

          def self.build_socket(transport, host, port)
            s = if transport == :udp
              UDPSocket.new(addr_family(host))
            else
              ::Socket.new(addr_family(host), :STREAM, 0)
            end
            s.setsockopt(:SOCKET, :REUSEADDR, 1)
            begin
              s.setsockopt(:SOCKET, :REUSEPORT, 1)
            rescue
              # Not available on this OS; ignore.
            end
            if transport == :udp
              s.bind(host, port)
            else
              s.bind(::Socket.pack_sockaddr_in(port, host))
              s.listen(64)
            end
            s
          end

          def self.addr_family(host)
            host.include?(":") ? ::Socket::AF_INET6 : ::Socket::AF_INET
          end

          # Phase 5 DoT (ADR-047). Wrap an accepted connection in TLS and complete
          # the handshake under a deadline (non-blocking accept loop so a slow
          # handshake can't hang the serial listener indefinitely). Returns the
          # SSLSocket, or nil on timeout / TLS error (caller drops the connection).
          # tel / client_addr enable listener.dot_handshake_ok/fail events so
          # inbound TLS problems (cert rollout mismatches, unsupported client
          # versions, scanners) are visible instead of silently dropped.
          # ADR-047 observability.
          def self.tls_accept(conn, ctx, timeout_ms, tel = nil, client_addr = nil)
            ssl = OpenSSL::SSL::SSLSocket.new(conn, ctx)
            ssl.sync_close = true
            deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (timeout_ms / 1000.0)
            begin
              ssl.accept_nonblock
              dot_listener_handshake_ok_event(tel, client_addr, ssl)
              ssl
            rescue IO::WaitReadable
              r = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
              if r > 0 && IO.select([conn], nil, nil, r)
                retry
              else
                dot_listener_handshake_fail_event(tel, client_addr, "timeout", nil)
                close_quiet(ssl)
              end
            rescue IO::WaitWritable
              r = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
              if r > 0 && IO.select(nil, [conn], nil, r)
                retry
              else
                dot_listener_handshake_fail_event(tel, client_addr, "timeout", nil)
                close_quiet(ssl)
              end
            rescue OpenSSL::SSL::SSLError, SystemCallError => e
              dot_listener_handshake_fail_event(tel, client_addr, "tls_error", e)
              close_quiet(ssl)
            end
          end

          def self.dot_listener_handshake_ok_event(tel, client_addr, ssl)
            tel << [:dot_observe, (Time.now.to_f * 1000).to_i, "listener_handshake_ok"] if tel
            return unless tel
            tel << [:event, :debug, "listener.dot_handshake_ok", {
              client_addr: client_addr, tls_version: ssl.ssl_version, cipher: ssl.cipher&.first
            }]
          end

          def self.dot_listener_handshake_fail_event(tel, client_addr, reason, error)
            tel << [:dot_observe, (Time.now.to_f * 1000).to_i, "listener_handshake_fail"] if tel
            return unless tel
            payload = {client_addr: client_addr, reason: reason}
            if error
              payload[:error_class] = error.class.name
              payload[:message] = error.message
            end
            tel << [:event, :info, "listener.dot_handshake_fail", payload]
          end

          # Close an IO, swallowing errors, and return nil.
          def self.close_quiet(io)
            io.close
          rescue
            nil
          end

          # Read one length-framed DNS query from an SSLSocket (non-blocking,
          # bounded by timeout_ms). Returns the payload or nil.
          # True when another frame is already available (or arrives within the
          # idle window) on an established stream connection. SSLSocket buffers
          # decrypted bytes internally, so `pending` must be consulted before
          # selecting on the raw io — otherwise a fully-buffered pipelined query
          # would sit unnoticed until the idle timeout expired.
          def self.stream_readable?(conn, idle_s)
            return true if conn.respond_to?(:pending) && conn.pending.to_i > 0
            !IO.select([conn.to_io], nil, nil, idle_s).nil?
          rescue IOError, Errno::EBADF
            false
          end

          def self.peer_addr(conn)
            conn.peeraddr[3]
          rescue
            nil
          end

          def self.read_framed(ssl, timeout_ms)
            deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (timeout_ms / 1000.0)
            len = ssl_read_n(ssl, 2, deadline)
            return nil unless len
            plen = len.unpack1("n")
            return nil if plen > 65_535
            ssl_read_n(ssl, plen, deadline)
          end

          def self.ssl_read_n(ssl, n, deadline)
            io = ssl.to_io
            buf = +""
            while buf.bytesize < n
              chunk = ssl.read_nonblock(n - buf.bytesize, exception: false)
              case chunk
              when nil
                return nil
              when :wait_readable
                r = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
                return nil if r <= 0 || !IO.select([io], nil, nil, r)
              when :wait_writable
                r = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
                return nil if r <= 0 || !IO.select(nil, [io], nil, r)
              else
                buf << chunk
              end
            end
            buf
          rescue OpenSSL::SSL::SSLError, IOError, SystemCallError
            nil
          end

          def self.send_back(transport, sock, conn, from, bytes)
            if transport == :udp
              sock.send(bytes, 0, from[3], from[1])
            else
              conn.write([bytes.bytesize].pack("n") + bytes)
            end
          end

          def self.build_refused(packet)
            decoded = Carbuncle::Resolver::Pure::Wire.decode(packet)
            response = Carbuncle::Resolver::Pure::Iterative.fail_response_for_query(decoded, :refused)
            Carbuncle::Resolver::Pure::Wire.encode(response)
          rescue
            nil
          end

          # Phase 2 spec §6.2 — emit a query.* telemetry event. nil-safe so
          # Phase 1 callers (no telemetry Ractor) can still spawn Listener.
          # JsonLogger inside TelemetryRactor filters by `level`, so emit
          # cost in production (info-only logs) is one Ractor message per
          # debug event; gating is option A (no extra emit-side check).
          def self.emit_query_event(tel, name, level, **payload)
            return unless tel
            tel << [:event, level, name, payload]
          end
        end
      end
    end
  end
end
