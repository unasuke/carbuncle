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
          include ListenerSupport

          W = Carbuncle::Resolver::Pure::Wire

          POLL_INTERVAL = 0.5
          # Pause after accept/recv fails for lack of fds, and how often to log it.
          ACCEPT_BACKOFF = 0.1
          ACCEPT_FAILED_LOG_INTERVAL = 1.0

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
            rescue Errno::EMFILE, Errno::ENFILE => e
              # Out of fds (Phase 6 spec C-3): keep the listener. Closing it, as
              # an unhandled error used to, took the port down for good.
              accept_failed(e)
              sleep ACCEPT_BACKOFF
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
            # Phase 6 spec C-6 (ADR-071): only UDP is cut to the client's buffer.
            @socket.send(W.fit_udp(bytes, query, @engine.limits), 0, from[3], from[1])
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
          #
          # Phase 6 spec C-1 (R-26): once a frame's first byte is in, the rest
          # of it and the reply's write get tcp_listener_read_timeout_ms. Every
          # wait is also cut into POLL_INTERVAL slices that check #stopped?, so
          # neither a quiet nor a half-sent connection holds up shutdown.
          def respond_tcp(conn, recv_at)
            client_addr = peer_addr(conn)
            idle = @engine.limits.tcp_listener_idle_timeout_ms / 1000.0
            frame_timeout = @engine.limits.tcp_listener_read_timeout_ms / 1000.0
            loop do
              return unless wait_readable_or_stop(conn, monotonic + idle)
              recv_at ||= monotonic
              deadline = monotonic + frame_timeout
              len_bytes = io_read_n(conn, 2, deadline)
              return tcp_frame_timeout(client_addr) if len_bytes == :timeout
              return if len_bytes.nil?
              plen = len_bytes.unpack1("n")
              return if plen > 65535
              packet = io_read_n(conn, plen, deadline)
              return tcp_frame_timeout(client_addr) if packet == :timeout
              return if packet.nil?
              return unless rate_ok?(client_addr, packet) { |refused| write_tcp(conn, refused, monotonic + frame_timeout) }
              query = decode(packet)
              return if query.nil?
              bytes, meta = @engine.iterator.handle(query)
              return tcp_frame_timeout(client_addr) unless write_tcp(conn, bytes, monotonic + frame_timeout)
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

          # @return [Boolean] false when the peer stopped reading past `deadline`
          #   (or the engine is stopping)
          def write_tcp(conn, bytes, deadline)
            rest = [bytes.bytesize].pack("n") + bytes
            until rest.empty?
              n = conn.write_nonblock(rest, exception: false)
              if n == :wait_writable
                return false unless wait_writable_or_stop(conn, deadline)
                next
              end
              rest = rest.byteslice(n..)
            end
            true
          end

          # Exact-n read with a deadline. Returns the bytes, :timeout when the
          # deadline passed, or nil on EOF / engine stop.
          def io_read_n(io, n, deadline)
            buf = "".b
            while buf.bytesize < n
              chunk = io.read_nonblock(n - buf.bytesize, exception: false)
              case chunk
              when nil
                return nil
              when :wait_readable
                return nil if @engine.stopped?
                return :timeout unless wait_readable_or_stop(io, deadline)
              else
                buf << chunk
              end
            end
            buf
          end

          # Wait for `io` until `deadline`, in POLL_INTERVAL slices so a stopped
          # engine is noticed. False on timeout or stop.
          def wait_readable_or_stop(io, deadline)
            loop do
              return false if @engine.stopped?
              remaining = deadline - monotonic
              return false if remaining <= 0
              return true if io.wait_readable([remaining, POLL_INTERVAL].min)
            end
          end

          def wait_writable_or_stop(io, deadline)
            loop do
              return false if @engine.stopped?
              remaining = deadline - monotonic
              return false if remaining <= 0
              return true if io.wait_writable([remaining, POLL_INTERVAL].min)
            end
          end

          def accept_failed(error)
            now = monotonic
            return if @accept_failed_logged_at && now - @accept_failed_logged_at < ACCEPT_FAILED_LOG_INTERVAL
            @accept_failed_logged_at = now
            @engine.log(:warn, "listener.accept_failed", listener_id: @id, error: "#{error.class}: #{error.message}")
          end

          def tcp_frame_timeout(client_addr)
            @engine.log(:debug, "listener.tcp_frame_timeout", client: client_addr)
            nil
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
        end
      end
    end
  end
end
