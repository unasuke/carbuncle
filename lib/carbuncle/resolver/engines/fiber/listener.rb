# frozen_string_literal: true

require "socket"
require "openssl"
require "async/semaphore"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 3 spec §6.9 — FiberEngine UDP/TCP listener.
        #
        # Owns one already-bound socket (built by the Engine so bind failures
        # surface from #start). Runs under the fiber scheduler: IO#wait_readable
        # yields cooperatively with a 0.5s poll so the loop can notice
        # @engine.stopped? and exit when sockets are closed on shutdown. Each
        # accepted query is serviced in its own fiber (task.async), so a slow
        # upstream never blocks other clients.
        #
        # Feature parity with the RactorEngine Listener: per-client TokenBucket
        # rate limit, query.received / query.resolved / query.blocked structured
        # logs at the same levels with the same payload + query_log gate, and a
        # telemetry row via Shared::TelemetryWriter.
        class Listener
          W = Carbuncle::Resolver::Pure::Wire
          TW = Carbuncle::Resolver::Shared::TelemetryWriter

          # Reply shape TelemetryWriter.build_query_row expects.
          Reply = Data.define(:decision, :upstream, :cache, :dnssec_state, :rcode)

          POLL_INTERVAL = 0.5

          def initialize(engine:, id:, transport:, socket:, tls_context: nil, bucket_capacity: 10_000)
            @engine = engine
            @id = id
            @transport = transport
            @socket = socket
            @tls_context = tls_context # Phase 5 DoT: server SSLContext for :dot
            @bucket_capacity = bucket_capacity
            @buckets = {} # client_addr String => Shared::TokenBucket
            # Live DoT connections on this listener (ADR-052). Since ADR-049 a
            # connection outlives its query, so one fiber per accept is no
            # longer self-limiting — without this a client can pin arbitrarily
            # many fds and fibers by opening connections and going quiet. Plain
            # Integer: the fiber engine is one reactor thread, no lock needed.
            @dot_conns = 0
            # Same for plain TCP (ADR-053). 53/TCP carries UDP truncation
            # fallback for every client on the network, so it is the wider
            # exposure of the two even though DoT got the cap first.
            @tcp_conns = 0
            # Throttles how many TLS handshakes run at once (ADR-054). Built
            # lazily inside the reactor, like the iterator's upstream pool.
            @handshake_sem = nil
          end

          # @param task [Async::Task] parent task used to spawn per-query fibers
          def run(task)
            loop do
              break if @engine.stopped?
              begin
                next unless @socket.wait_readable(POLL_INTERVAL)
              rescue IOError, Errno::EBADF
                break
              end
              case @transport
              when :udp
                accept_udp(task)
              when :dot
                accept_dot(task)
              else
                accept_tcp(task)
              end
            rescue IOError, Errno::EBADF
              break
            end
          ensure
            begin
              @socket.close
            rescue
              nil
            end
          end

          private

          def accept_udp(task)
            packet, from = @socket.recvfrom_nonblock(65535)
            recv_at = monotonic
            client_addr = from[3]
            return unless rate_ok?(client_addr, packet) { |refused| @socket.send(refused, 0, from[3], from[1]) }
            task.async { respond_udp(packet, from, client_addr, recv_at) }
          rescue IO::WaitReadable, IO::WaitWritable
            nil
          end

          # tcp_max_connections, enforced the same way as the DoT cap (ADR-053):
          # since ADR-049 a TCP connection outlives its query, so unbounded
          # accepts would let a quiet client hold fibers and fds indefinitely.
          def accept_tcp(task)
            conn = @socket.accept_nonblock(exception: false)
            return if conn == :wait_readable || conn.nil?
            if @tcp_conns >= @engine.limits.tcp_max_connections
              tcp_conn_refused_event(peer_addr(conn))
              begin
                conn.close
              rescue
                nil
              end
              return
            end
            @tcp_conns += 1
            recv_at = monotonic
            task.async { respond_tcp(conn, recv_at) }
          end

          def respond_udp(packet, from, client_addr, recv_at)
            query = decode(packet)
            return if query.nil?
            bytes, meta = @engine.iterator.handle(query)
            @socket.send(bytes, 0, from[3], from[1])
            after_send(query, meta, client_addr, recv_at, :udp)
          rescue IOError, Errno::EBADF
            nil
          end

          # A stream client may send any number of queries down one connection —
          # RFC 7766 §6.2.3 — so serve them in a loop and only close when the
          # peer goes away, sends garbage, or sits idle past the limit. Closing
          # after the first response breaks every client that reuses its
          # connection (systemd-resolved, stubby, ...) while leaving one-shot
          # clients like kdig working, which is why this went unnoticed.
          def respond_tcp(conn, recv_at)
            client_addr = peer_addr(conn)
            idle = @engine.limits.tcp_listener_idle_timeout_ms / 1000.0
            loop do
              return unless conn.wait_readable(idle)
              recv_at ||= monotonic
              len_bytes = conn.read(2)
              return if len_bytes.nil? || len_bytes.bytesize < 2
              plen = len_bytes.unpack1("n")
              return if plen > 65535
              packet = conn.read(plen)
              return if packet.nil? || packet.bytesize < plen
              return unless rate_ok?(client_addr, packet) { |refused| write_tcp(conn, refused) }
              query = decode(packet)
              return if query.nil?
              bytes, meta = @engine.iterator.handle(query)
              write_tcp(conn, bytes)
              after_send(query, meta, client_addr, recv_at, :tcp)
              recv_at = nil # the next query's clock starts when its bytes arrive
            end
          rescue IOError, Errno::EBADF
            nil
          ensure
            @tcp_conns -= 1
            begin
              conn.close
            rescue
              nil
            end
          end

          def write_tcp(conn, bytes)
            conn.write([bytes.bytesize].pack("n") + bytes)
          end

          # Phase 5 DoT (ADR-047). Accept a connection and service it (TLS
          # handshake + framed query) in its own fiber, so a slow handshake never
          # stalls the accept loop.
          #
          # dot_max_connections is enforced here, before the handshake (ADR-052):
          # at capacity the handshake would be pure wasted CPU, and refusing
          # early is what makes the cap useful against a flood. The counted
          # quantity is therefore accepted-and-not-yet-closed connections,
          # including the ones still handshaking.
          def accept_dot(task)
            conn = @socket.accept_nonblock(exception: false)
            return if conn == :wait_readable || conn.nil?
            if @dot_conns >= @engine.limits.dot_max_connections
              dot_conn_refused_event(peer_addr(conn))
              begin
                conn.close
              rescue
                nil
              end
              return
            end
            @dot_conns += 1
            recv_at = monotonic
            task.async { respond_dot(conn, recv_at) }
          end

          # Same persistent-connection contract as respond_tcp, with a longer
          # idle window: RFC 7858 §3.4 says a completed TLS handshake signals
          # that both parties are willing to keep the connection open, and the
          # handshake is far too expensive to redo per query. The per-message
          # read deadline stays bounded separately so a half-sent frame cannot
          # pin the fiber for the whole idle window.
          def respond_dot(conn, recv_at)
            ssl = OpenSSL::SSL::SSLSocket.new(conn, @tls_context)
            ssl.sync_close = true
            client_addr = peer_addr(conn)
            return unless handshake_throttled { tls_accept(ssl, client_addr) }
            io = ssl.to_io
            idle = @engine.limits.dot_listener_idle_timeout_ms / 1000.0
            read_timeout = @engine.limits.dot_listener_handshake_timeout_ms / 1000.0
            loop do
              # `pending` covers bytes already decrypted into the SSL buffer —
              # waiting on the raw io would stall on those.
              return if ssl.pending.zero? && !io.wait_readable(idle)
              recv_at ||= monotonic
              deadline = monotonic + read_timeout
              len_bytes = ssl_read_n(ssl, 2, deadline)
              return if len_bytes.nil?
              plen = len_bytes.unpack1("n")
              return if plen > 65_535
              packet = ssl_read_n(ssl, plen, deadline)
              return if packet.nil?
              return unless rate_ok?(client_addr, packet) { |refused| ssl_write_framed(ssl, refused) }
              query = decode(packet)
              return if query.nil?
              bytes, meta = @engine.iterator.handle(query)
              ssl_write_framed(ssl, bytes)
              after_send(query, meta, client_addr, recv_at, :dot)
              recv_at = nil
            end
          rescue IOError, Errno::EBADF, OpenSSL::SSL::SSLError
            nil
          ensure
            @dot_conns -= 1
            begin
              ssl&.close
            rescue
              nil
            end
          end

          # dot_max_concurrent_handshakes (ADR-054). A TLS handshake is the one
          # expensive thing this listener does — asymmetric crypto on the single
          # reactor thread — so a burst of them starves the queries of already
          # established connections even while dot_max_connections is happy.
          # This is a throttle, not a cap: connections queue for a slot rather
          # than being refused, and dot_max_connections bounds how many can be
          # queued at all. The semaphore is held for the handshake only, never
          # for the life of the connection.
          def handshake_throttled(&block)
            sem = (@handshake_sem ||= Async::Semaphore.new(@engine.limits.dot_max_concurrent_handshakes))
            @engine.incr(:dot_handshakes_throttled) if sem.blocking?
            sem.acquire(&block)
          end

          # Cooperative TLS handshake bounded by dot_listener_handshake_timeout_ms;
          # returns false on timeout / TLS error (the connection is dropped).
          # Emits listener.dot_handshake_ok/fail so inbound TLS problems (cert
          # rollout mismatches, unsupported client versions, scanners) are visible
          # instead of silently dropped. ADR-047 observability.
          def tls_accept(ssl, client_addr = nil)
            deadline = monotonic + (@engine.limits.dot_listener_handshake_timeout_ms / 1000.0)
            io = ssl.to_io
            begin
              ssl.accept_nonblock
              dot_listener_handshake_ok_event(client_addr, ssl)
              true
            rescue IO::WaitReadable
              r = deadline - monotonic
              if r > 0 && io.wait_readable(r)
                retry
              else
                dot_listener_handshake_fail_event(client_addr, "timeout", nil)
                false
              end
            rescue IO::WaitWritable
              r = deadline - monotonic
              if r > 0 && io.wait_writable(r)
                retry
              else
                dot_listener_handshake_fail_event(client_addr, "timeout", nil)
                false
              end
            rescue OpenSSL::SSL::SSLError, SystemCallError => e
              dot_listener_handshake_fail_event(client_addr, "tls_error", e)
              false
            end
          end

          def dot_listener_handshake_ok_event(client_addr, ssl)
            @engine.observe_dot("listener_handshake_ok")
            @engine.log(:debug, "listener.dot_handshake_ok",
              client_addr: client_addr, tls_version: ssl.ssl_version, cipher: ssl.cipher&.first)
          end

          # warn, not info: unlike a failed handshake (scanners, stray probes)
          # this means a legitimate client was turned away, and the operator has
          # to either raise the cap or find out who is holding the connections.
          def dot_conn_refused_event(client_addr)
            @engine.incr(:dot_conns_refused)
            @engine.observe_dot("listener_conn_refused")
            @engine.log(:warn, "listener.dot_conn_refused",
              client_addr: client_addr, limit: @engine.limits.dot_max_connections)
          end

          # No hourly column for this one: the stats_hourly dot_* family is
          # DoT-scoped by design, so plain TCP gets the warn event plus a live
          # counter in the control-plane `stats` snapshot instead.
          def tcp_conn_refused_event(client_addr)
            @engine.incr(:tcp_conns_refused)
            @engine.log(:warn, "listener.tcp_conn_refused",
              client_addr: client_addr, limit: @engine.limits.tcp_max_connections)
          end

          def dot_listener_handshake_fail_event(client_addr, reason, error)
            @engine.observe_dot("listener_handshake_fail")
            payload = {client_addr: client_addr, reason: reason}
            if error
              payload[:error_class] = error.class.name
              payload[:message] = error.message
            end
            @engine.log(:info, "listener.dot_handshake_fail", **payload)
          end

          def peer_addr(conn)
            conn.peeraddr[3]
          rescue
            nil
          end

          def ssl_write_framed(ssl, bytes)
            ssl.write([bytes.bytesize].pack("n") + bytes)
          end

          # Cooperative exact-n read from an SSLSocket (yields to the reactor).
          def ssl_read_n(ssl, n, deadline)
            buf = +""
            io = ssl.to_io
            while buf.bytesize < n
              chunk = ssl.read_nonblock(n - buf.bytesize, exception: false)
              case chunk
              when nil
                return nil
              when :wait_readable
                r = deadline - monotonic
                return nil if r <= 0 || !io.wait_readable(r)
              when :wait_writable
                r = deadline - monotonic
                return nil if r <= 0 || !io.wait_writable(r)
              else
                buf << chunk
              end
            end
            buf
          end

          # Per-client TokenBucket rate limit. Returns true when allowed; on
          # denial increments queries_rate_limited, emits query.rate_limited,
          # and yields the REFUSED bytes to the caller-supplied sender.
          def rate_ok?(client_addr, packet)
            now = monotonic
            bucket = @buckets.delete(client_addr) ||
              Carbuncle::Resolver::Shared::TokenBucket.new(qps: @engine.limits.per_client_qps, burst: @engine.limits.per_client_burst, now: now)
            allowed = bucket.consume(now)
            @buckets[client_addr] = bucket
            @buckets.shift while @buckets.size > @bucket_capacity
            return true if allowed

            @engine.incr(:queries_rate_limited)
            @engine.log(:info, "query.rate_limited", client_addr: client_addr)
            refused = build_refused(packet)
            yield refused if refused
            false
          end

          def build_refused(packet)
            decoded = W.decode(packet)
            response = Carbuncle::Resolver::Pure::Iterative.fail_response_for_query(decoded, :refused)
            W.encode(response)
          rescue
            nil
          end

          def decode(packet)
            W.decode(packet)
          rescue W::DecodeError
            nil
          end

          # query.received (debug) before dispatch + query.resolved/blocked
          # (info) after send, then the telemetry row. Mirrors the RactorEngine
          # Listener exactly (same names, levels, payload, query_log gate).
          def after_send(query, meta, client_addr, recv_at, transport)
            response_sent_at = monotonic
            # Counted before the `return unless qq` below and before any
            # query_log gating: this is the denominator-mate of
            # listener_handshake_ok, so it must track responses actually sent
            # over DoT, not the subset that gets persisted (ADR-051).
            @engine.observe_dot("listener_queries") if transport == :dot
            qq = query.questions.first
            return unless qq

            qlog = @engine.query_log
            received_payload = {
              listener_id: @id.to_s,
              transport: transport,
              client_addr: client_addr,
              qtype: qq.qtype
            }
            received_payload[:qname] = qq.qname if qlog == :full
            @engine.log(:debug, "query.received", **received_payload)

            latency_ms = (response_sent_at - recv_at) * 1000.0
            decision = meta[:decision]
            if decision == "allow"
              unless qlog == :blocked_only
                @engine.log(:info, "query.resolved",
                  qname: qq.qname, qtype: qq.qtype,
                  decision: decision, cache: meta[:cache],
                  rcode: meta[:rcode], latency_ms: latency_ms)
              end
            else
              @engine.log(:info, "query.blocked",
                qname: qq.qname, qtype: qq.qtype,
                decision: decision, rcode: meta[:rcode])
            end

            reply = Reply.new(
              decision: meta[:decision], upstream: meta[:upstream],
              cache: meta[:cache], dnssec_state: meta[:dnssec_state], rcode: meta[:rcode]
            )
            row = TW.build_query_row(
              qname: qq.qname, qtype: qq.qtype, client_addr: client_addr,
              recv_at: recv_at, response_sent_at: response_sent_at, reply: reply,
              engine: @engine.class::NAME
            )
            # DNSSEC tally observation, independent of the blocked_only skip below
            # (allow rows are dropped from queries_* but still counted). ADR-041.
            @engine.telemetry.observe_dnssec(row[:ts], row[:dnssec_state]) if row[:dnssec_state]
            unless qlog == :blocked_only && TW.skip_for_blocked_only?(row)
              @engine.incr(:queries_recorded)
              @engine.incr(:"queries_decision_#{row[:decision]}") if row[:decision]
              @engine.telemetry.record_query(row)
            end
          end

          def monotonic
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end
        end
      end
    end
  end
end
