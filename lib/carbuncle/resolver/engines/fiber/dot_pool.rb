# frozen_string_literal: true

require "socket"
require "openssl"
require "async/semaphore"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Pooled upstream DoT connections for the FiberEngine, keyed by
        # (address, port). Used by forwarding (ADR-045) and by opportunistic DoT
        # to authoritatives (ADoT spec §4.2), each with its own instance.
        #
        # One in-flight query per connection; up to `max_conns_per_key`
        # connections per key, guarded by an Async::Semaphore (a caller waits
        # when all are busy). Idle connections expire after `idle_timeout_ms`.
        #
        # The pool knows nothing about event names or counters: `query` returns
        # a Result and the caller logs / counts from it.
        class DotPool
          TLS = Carbuncle::Resolver::Shared::Tls

          # kind:
          #   :ok                — bytes holds the response payload (not checked)
          #   :connect_refused   — ECONNREFUSED, or ECONNRESET during connect
          #   :connect_timeout   — connect timed out, or any other connect error
          #   :handshake_timeout — TLS handshake did not finish before the deadline
          #   :handshake         — TLS handshake failed
          #   :verify            — verify_peer! failed (strict forwarders only)
          #   :timeout           — write / read did not finish before the deadline
          #   :eof               — peer closed the connection
          #   :bad_response      — a response arrived but `validate` rejected it
          #                        (the connection is closed, not pooled)
          #   :no_capacity       — may_open said no, so no connection was opened
          # new_connection: whether this call completed a new handshake;
          # handshake_ms / tls_version / cipher describe that handshake.
          # writes: how many times the query was written to the wire (2 when a
          # pooled connection turned out closed and a fresh one was used).
          Result = Data.define(:kind, :bytes, :error, :new_connection, :handshake_ms, :tls_version, :cipher, :writes) do
            def self.build(kind, bytes: nil, error: nil, handshake: nil, writes: 0)
              new(kind: kind, bytes: bytes, error: error, new_connection: !handshake.nil?,
                handshake_ms: handshake&.fetch(:ms), tls_version: handshake&.fetch(:tls_version),
                cipher: handshake&.fetch(:cipher), writes: writes)
            end

            def self.failure(kind, error: nil, handshake: nil, writes: 0)
              build(kind, error: error, handshake: handshake, writes: writes)
            end

            def ok?
              kind == :ok
            end
          end

          def initialize(max_conns_per_key:, idle_timeout_ms:)
            @max_conns_per_key = max_conns_per_key
            @idle_timeout_ms = idle_timeout_ms
            @sems = {}      # key => Async::Semaphore
            @idle = {}      # key => Array<[ssl, last_used_monotonic]>
            @contexts = {}  # TLS settings => OpenSSL::SSL::SSLContext (built once)
            @open = 0       # connections that exist, idle or in use (connecting and handshaking included)
            @keys = {}.compare_by_identity  # established ssl => key
            @established = Hash.new(0)      # key => established connections, idle or in use
          end

          # Connections that currently exist (idle + in use).
          attr_reader :open

          # Send `packet` over a pooled connection to `forwarder` (anything
          # answering address / port / profile / auth_name / spki_pins /
          # ca_file) and return a Result. A pooled connection that turns out
          # to have been closed by the peer is replaced by a fresh one once;
          # only a fresh connection's EOF is reported as :eof.
          #
          # `may_open` is consulted before opening a new connection; returning
          # false yields :no_capacity. `validate`, when given, is called with
          # the response bytes before the connection goes back to the pool: a
          # connection that just returned a response the caller rejects is not
          # worth keeping (it would be picked up again for the next query).
          # Phase 6 spec C-4: waiting for one of the key's connections is bounded
          # by `acquire_timeout` seconds (default: the query timeout); past it
          # the result is :pool_timeout and nothing was sent.
          def query(forwarder, packet, handshake_timeout_ms:, query_timeout_ms:, may_open: nil, validate: nil, acquire_timeout: nil)
            key = key_for(forwarder.address, forwarder.port)
            sem = (@sems[key] ||= Async::Semaphore.new(@max_conns_per_key))
            acquire_timeout ||= query_timeout_ms / 1000.0
            begin
              Async::Task.current.with_timeout(acquire_timeout) { sem.acquire }
            rescue Async::TimeoutError
              return Result.failure(:pool_timeout)
            end
            begin
              exchange_on_pool(key, forwarder, packet, handshake_timeout_ms, query_timeout_ms, may_open, validate)
            ensure
              sem.release
            end
          end

          def exchange_on_pool(key, forwarder, packet, handshake_timeout_ms, query_timeout_ms, may_open, validate)
            prior_writes = 0
            if (ssl = take_idle(key))
              result = exchange(ssl, packet, query_timeout_ms, handshake: nil, prior_writes: 0)
              return finish(key, ssl, result, validate) unless result.kind == :eof
              close_ssl(ssl) # closed by the peer while idle: retry once on a fresh one
              prior_writes = result.writes
            end
            return Result.failure(:no_capacity, writes: prior_writes) if may_open && !may_open.call
            ssl, handshake, failure = open_connection(forwarder, handshake_timeout_ms)
            return failure.with(writes: prior_writes) if failure
            finish(key, ssl, exchange(ssl, packet, query_timeout_ms, handshake: handshake, prior_writes: prior_writes), validate)
          end

          # Close every idle connection to (address, port), e.g. after that
          # server failed. Connections in use are left to finish their query.
          def close_idle(address, port)
            list = @idle.delete(key_for(address, port))
            list&.each { |ssl, _| close_ssl(ssl) }
          end

          # Drop everything kept for (address, port): its idle connections and
          # its semaphore. For callers whose set of keys is not fixed (ADoT
          # meets a new authoritative address with every referral), so the
          # pool's bookkeeping is bounded by what the caller remembers. A
          # semaphore still held by a query in flight is kept.
          def forget(address, port)
            key = key_for(address, port)
            close_idle(address, port)
            sem = @sems[key]
            @sems.delete(key) if sem && sem.empty?
          end

          # Number of (address, port) keys holding a semaphore. For tests.
          def key_count
            @sems.size
          end

          # Whether a connection to (address, port) has completed its
          # handshake and is still open, idle or in use. One still handshaking
          # does not count.
          def established?(address, port)
            @established[key_for(address, port)].positive?
          end

          # Close the idle connection that has been idle longest, across all
          # keys. Returns [address, port, idle_ms] or nil when nothing is idle.
          def evict_oldest_idle
            oldest = nil
            @idle.each do |key, list|
              list.each_with_index do |(_, last), i|
                oldest = [key, i, last] if oldest.nil? || last < oldest[2]
              end
            end
            return nil if oldest.nil?
            key, i, last = oldest
            ssl, = @idle[key].delete_at(i)
            close_ssl(ssl)
            [key[0], key[1], ((monotonic - last) * 1000).round]
          end

          def close_all
            @idle.each_value { |list| list.each { |ssl, _| close_ssl(ssl) } }
            @idle.clear
          end

          private

          def key_for(address, port)
            [address.to_s, port]
          end

          def finish(key, ssl, result, validate = nil)
            result = result.with(kind: :bad_response) if result.ok? && validate && !validate.call(result.bytes)
            result.ok? ? stash_idle(key, ssl) : close_ssl(ssl)
            result
          end

          def exchange(ssl, packet, timeout_ms, handshake:, prior_writes:)
            writes = prior_writes + 1
            deadline = monotonic + (timeout_ms / 1000.0)
            ssl.write([packet.bytesize].pack("n") + packet)
            len = ssl_read_n(ssl, 2, deadline)
            bytes = len.is_a?(String) ? ssl_read_n(ssl, len.unpack1("n"), deadline) : len
            return Result.failure(bytes, handshake: handshake, writes: writes) if bytes.is_a?(Symbol)
            Result.build(:ok, bytes: bytes, handshake: handshake, writes: writes)
          rescue Errno::EPIPE, Errno::ECONNRESET, IOError, OpenSSL::SSL::SSLError => e
            # A write or read on a socket the peer has closed or reset.
            Result.failure(:eof, error: e, handshake: handshake, writes: writes)
          rescue => e
            Result.failure(:timeout, error: e, handshake: handshake, writes: writes)
          end

          # Open + handshake cooperatively (connect_nonblock yields to the
          # reactor). connect and handshake share one deadline.
          # @return [Array(ssl, handshake_info, nil)] or [nil, nil, Result]
          def open_connection(forwarder, timeout_ms)
            started = monotonic
            deadline = started + (timeout_ms / 1000.0)
            # Counted before the connect yields: a caller's may_open checks
            # `open` against a cap, and every fiber passing that check while
            # earlier connects were still in flight would overshoot it.
            @open += 1
            sock = begin
              Socket.tcp(forwarder.address.to_s, forwarder.port, connect_timeout: timeout_ms / 1000.0)
            rescue Errno::ECONNREFUSED, Errno::ECONNRESET => e
              # A reset answering the SYN is a refusal too (the listener went
              # away between SYN and accept).
              @open -= 1
              return [nil, nil, Result.failure(:connect_refused, error: e)]
            rescue => e
              @open -= 1
              return [nil, nil, Result.failure(:connect_timeout, error: e)]
            end
            ssl = begin
              OpenSSL::SSL::SSLSocket.new(sock, context_for(forwarder))
            rescue => e
              @open -= 1
              begin
                sock.close
              rescue
                nil
              end
              return [nil, nil, Result.failure(:handshake, error: e)]
            end
            ssl.sync_close = true
            ssl.hostname = forwarder.auth_name if forwarder.auth_name
            begin
              ssl.connect_nonblock
            rescue IO::WaitReadable
              r = deadline - monotonic
              return abandon(ssl, :handshake_timeout, nil) if r <= 0 || !sock.wait_readable(r)
              retry
            rescue IO::WaitWritable
              r = deadline - monotonic
              return abandon(ssl, :handshake_timeout, nil) if r <= 0 || !sock.wait_writable(r)
              retry
            rescue => e
              return abandon(ssl, :handshake, e)
            end
            begin
              TLS.verify_peer!(ssl, profile: forwarder.profile, auth_name: forwarder.auth_name, spki_pins: forwarder.spki_pins)
            rescue => e
              return abandon(ssl, :verify, e)
            end
            info = {ms: ((monotonic - started) * 1000).round, tls_version: ssl.ssl_version, cipher: ssl.cipher&.first}
            key = key_for(forwarder.address, forwarder.port)
            @keys[ssl] = key
            @established[key] += 1
            [ssl, info, nil]
          end

          def abandon(ssl, kind, error)
            close_ssl(ssl)
            [nil, nil, Result.failure(kind, error: error)]
          end

          # Keyed by the TLS settings, not the address: every ADoT connection
          # uses the same opportunistic settings and shares one context, while
          # forwarders with different auth names or pins still get their own.
          def context_for(forwarder)
            settings = [forwarder.profile, forwarder.auth_name, forwarder.spki_pins, forwarder.ca_file]
            @contexts[settings] ||= TLS.build_client_context(
              profile: forwarder.profile, auth_name: forwarder.auth_name,
              spki_pins: forwarder.spki_pins, ca_file: forwarder.ca_file
            )
          end

          # Take a live, non-expired idle connection for `key`, closing any that
          # are dead or past idle_timeout_ms.
          def take_idle(key)
            list = @idle[key]
            return nil if list.nil? || list.empty?
            now = monotonic
            while (pair = list.shift)
              ssl, last = pair
              if dead?(ssl) || (now - last) * 1000.0 > @idle_timeout_ms
                close_ssl(ssl)
                next
              end
              return ssl
            end
            nil
          end

          def stash_idle(key, ssl)
            return close_ssl(ssl) if dead?(ssl)
            (@idle[key] ||= []) << [ssl, monotonic]
          end

          def dead?(ssl)
            ssl.nil? || (ssl.respond_to?(:closed?) && ssl.closed?)
          end

          def close_ssl(ssl)
            return if ssl.nil? || ssl.closed?
            @open -= 1
            if (key = @keys.delete(ssl))
              @established[key] -= 1
              @established.delete(key) if @established[key].zero?
            end
            ssl.close
          rescue
            nil
          end

          # Cooperative exact-n read from an SSLSocket. Returns the bytes, or
          # :eof when the peer closed first, or :timeout past the deadline.
          def ssl_read_n(ssl, n, deadline)
            buf = +""
            io = ssl.to_io
            while buf.bytesize < n
              chunk = ssl.read_nonblock(n - buf.bytesize, exception: false)
              case chunk
              when nil
                return :eof
              when :wait_readable
                r = deadline - monotonic
                return :timeout if r <= 0 || !io.wait_readable(r)
              when :wait_writable
                r = deadline - monotonic
                return :timeout if r <= 0 || !io.wait_writable(r)
              else
                buf << chunk
              end
            end
            buf
          end

          def monotonic
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end
        end
      end
    end
  end
end
