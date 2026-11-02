# frozen_string_literal: true

require "socket"
require "securerandom"
require "openssl"

module Carbuncle
  module Resolver
    module Reference
      # Single-threaded UDP+TCP driver that calls Pure layer in a loop.
      # All response Messages are constructed by the Pure layer; this driver
      # only owns I/O and orchestration.
      class SyncDriver
        attr_reader :listen_host, :listen_port, :listen_tcp_port

        # RFC 8198 aggressive negative cache (nil when DNSSEC is off). Exposed so
        # operators/tests can inspect or pre-seed validated denial ranges.
        attr_reader :aggressive

        # @param upstream_port_map [Hash<String,Integer>, nil] test-only override
        #   mapping bare IP strings to non-53 ports. Used by the E2E harness so
        #   stub authoritative servers can bind ephemeral ports without root.
        # @param trust_anchors [Pure::DNSSEC::TrustAnchor::Anchors, nil] when
        #   present (and non-empty), DNSSEC validation runs as a 2nd pass and
        #   upstream queries carry DO=1 (Phase 4 / ADR-036).
        # @param upstream [Shared::Config::Upstream, nil] forwarding config; when
        #   mode is :forwarding, queries are forwarded over DoT instead of being
        #   resolved iteratively (Phase 5 / ADR-044).
        # @param local_zones [Hash{String=>true}] RFC 6303 zones answered
        #   locally (ADR-060); Pure::LocalZones.build(enabled: false) turns
        #   them off.
        def initialize(listen:, root_hints:, limits:, policy_snapshot:, cache:, logger:, block_mode: :nxdomain, upstream_port_map: nil, trust_anchors: nil, upstream: nil, local_zones: Pure::LocalZones::DEFAULT)
          host, port = listen.split(":")
          @listen_host = host
          @listen_port = Integer(port)
          @root_hints = root_hints.dup.freeze
          @limits = limits
          @policy_snapshot = policy_snapshot
          @cache = cache
          @logger = logger
          @block_mode = block_mode
          @upstream_port_map = upstream_port_map
          @trust_anchors = trust_anchors
          @upstream = upstream
          @local_zones = local_zones
          @aggressive = trust_anchors ? Pure::DNSSEC::AggressiveCache.new(capacity: 10_000) : nil
          @stop = false
          @udp_sock = nil
          @tcp_sock = nil
          # Open TCP connections, served alongside the listeners by serve_once
          # (Phase 6 spec D-3): conn => {buf:, active_at:, frame_at:}.
          @tcp_conns = {}
        end

        def start
          if @listen_port == 0
            # Ephemeral mode for tests: pick TCP port first (more constrained),
            # then bind UDP to the same number. Easier than reconciling two
            # independent ephemeral picks.
            @tcp_sock = TCPServer.new(@listen_host, 0)
            chosen = @tcp_sock.addr[1]
            @udp_sock = UDPSocket.new
            @udp_sock.bind(@listen_host, chosen)
            @listen_port = chosen
            @listen_tcp_port = chosen
          else
            @udp_sock = UDPSocket.new
            @udp_sock.bind(@listen_host, @listen_port)
            @tcp_sock = TCPServer.new(@listen_host, @listen_port)
            @listen_tcp_port = @listen_port
          end
          install_signal_handlers
          @logger.info("driver.started", host: @listen_host, port: @listen_port)
          loop do
            break if @stop
            serve_once
          end
          @logger.info("driver.stopped")
        ensure
          @tcp_conns.each_key { |conn| close_quietly(conn) }
          @tcp_conns.clear
          @udp_sock&.close
          @tcp_sock&.close
        end

        def stop
          @stop = true
        end

        # Resolve a client query end-to-end (iterative) and return the response
        # Message, without binding any socket. Public so one-shot callers such as
        # carbuncle-resolve can reuse the resolution loop. `handle` calls this with
        # the default (qname_minimization off) to preserve historical behaviour;
        # the one-shot CLI passes the daemon-matching default (on).
        # @param query [Pure::Wire::Message]
        # @param qname_minimization [Boolean]
        # @return [Pure::Wire::Message]
        def resolve(query, qname_minimization: false)
          if dnssec_enabled? && (synthesized = aggressive_consult(query))
            return synthesized
          end
          # One deadline for the whole query, DNSSEC sub-resolutions included
          # (Phase 6 spec R-44).
          deadline = monotonic + (@limits.total_resolve_timeout_ms / 1000.0)
          # With DNSSEC on, a miss is cached only after validation (Phase 6
          # spec B-5): the run reports whether it hit and defers the write.
          @run_outcome = {hit_state: nil, deferred: false}
          response =
            if forwarding?
              run_forwarder(query, defer_cache: dnssec_enabled?)
            else
              run_state_machine(Pure::Iterative.initial(
                query: query, limits: @limits, root_hints: @root_hints,
                qname_minimization: qname_minimization, dnssec: dnssec_enabled?
              ), deadline: deadline, defer_cache: dnssec_enabled?)
            end
          return response unless dnssec_enabled?
          finalize_dnssec(query, response, deadline, @run_outcome)
        end

        def forwarding?
          @upstream&.forwarding? || false
        end

        # RFC 8198: on a real cache miss, try to synthesise NXDOMAIN/NODATA from
        # validated NSEC/NSEC3 ranges already in the aggressive cache — no
        # upstream query. Real cache entries take precedence.
        def aggressive_consult(query)
          q = query.questions.first
          return nil if q.nil?
          key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
          return nil if @cache.get(key, now: monotonic)
          kind = @aggressive.synthesize(q.qname.downcase, q.qtype, q.qclass, monotonic, limits: @limits)
          return nil unless kind
          soa = @aggressive.negative_soa(q.qname.downcase, monotonic)
          Shared::DnssecValidation.synthesize_negative(query, kind, soa)
        end

        def dnssec_enabled?
          !@trust_anchors.nil? && !@trust_anchors.empty?
        end

        private

        # DNSSEC 2nd pass (design doc ADR-033): validate the resolved answer via
        # the shared orchestration, then fail closed (SERVFAIL) on bogus or set
        # AD on secure. Fetches (DS/DNSKEY) are satisfied by internal DO=1
        # recursive resolutions; crypto runs synchronously (Fiber/Sync share this
        # — the Ractor engine swaps in the Validator Pool for `verify`).
        def finalize_dnssec(client_query, response, deadline, outcome = {})
          rcode = response.header.rcode
          return response unless rcode == Pure::Wire::RCODE[:noerror] || rcode == Pure::Wire::RCODE[:nxdomain]
          now = wall_clock
          hit_state = outcome[:hit_state]
          cd = client_query.header.cd == 1
          result =
            if !cd && (hit_state == :secure || hit_state == :insecure)
              Shared::DnssecValidation.cached_result(hit_state, client_query) # stored already validated (B-5)
            else
              Shared::DnssecValidation.validate(
                response: response, client_query: client_query, trust_anchors: @trust_anchors,
                now: now, limits: @limits,
                resolve_message: ->(name, qtype) { resolve_internal(name, qtype, deadline) },
                verify: ->(canonical, rrsig, keys) { Pure::DNSSEC.validate_rrset(canonical, rrsig, keys, now, limits: @limits) }
              )
            end
          store_validated(client_query, response, result, outcome, now)
          # RFC 8198: remember securely-denied ranges for local synthesis.
          if result.dnssec_state == :secure && (rcode == Pure::Wire::RCODE[:nxdomain] || negative_noerror?(response))
            Shared::DnssecValidation.aggressive_insert(@aggressive, response, monotonic, @limits)
          end
          Shared::DnssecValidation.apply(response, client_query, result)
        end

        # Phase 6 spec B-5 / ADR-069: cache the validated verdict (or, for CD=1,
        # the unvalidated answer as :indeterminate), write back an
        # :indeterminate hit that validated, never cache bogus or a timeout.
        def store_validated(client_query, response, result, outcome, wall_now)
          q = client_query.questions.first
          key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
          state = result.dnssec_state
          verdict = state == :secure || state == :insecure
          cd = client_query.header.cd == 1
          write = outcome[:deferred] ? (cd || verdict) : (outcome[:hit_state] == :indeterminate && !cd && verdict)
          return unless write
          entry =
            if cd
              Shared::CacheWrite.answer_entry(question: q, response: response, limits: @limits, now: monotonic)
            else
              Shared::CacheWrite.answer_entry(question: q, response: response, limits: @limits, now: monotonic,
                dnssec_state: state, wall_now: wall_now)
            end
          @cache.put(key, entry) if entry
        end

        def negative_noerror?(response)
          response.header.rcode == Pure::Wire::RCODE[:noerror] &&
            response.answers.none? { |rr| !rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
        end

        # Internal DO=1 recursive resolution for a Chain fetch (DS/DNSKEY). Runs
        # the same state machine but never re-enters the DNSSEC 2nd pass.
        # Past `deadline` it answers :timeout (R-44).
        def resolve_internal(qname, qtype, deadline)
          return :timeout if monotonic >= deadline
          q = build_internal_query(qname, qtype)
          # In forwarding mode DS/DNSKEY sub-resolutions are forwarded too (cached
          # + consistent with the answer path); otherwise iterate. ADR-048.
          msg =
            if forwarding?
              run_forwarder(q)
            else
              state = Pure::Iterative.initial(
                query: q, limits: @limits, root_hints: @root_hints,
                qname_minimization: false, dnssec: true
              )
              run_state_machine(state, deadline: deadline)
            end
          (monotonic >= deadline) ? :timeout : msg
        end

        def build_internal_query(qname, qtype)
          header = Pure::Wire::Header.new(
            id: 0, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
            z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
          )
          Pure::Wire::Message.new(
            header: header,
            questions: [Pure::Wire::Question.new(qname: qname, qtype: qtype, qclass: Pure::Wire::CLASS_IN)].freeze,
            answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
          )
        end

        # Wall-clock seconds for RRSIG inception/expiration checks (cache TTLs use
        # the monotonic clock; DNSSEC validity needs real time).
        def wall_clock
          Process.clock_gettime(Process::CLOCK_REALTIME).to_i
        end

        def install_signal_handlers
          %w[INT TERM].each do |sig|
            old_handler = Signal.trap(sig) {
              @stop = true
            }
            # Don't override custom handlers in tests
            (@previous_handlers ||= {})[sig] = old_handler
          end
        rescue ArgumentError
          # Signal not available; ignore.
        end

        # One thread, one select over the listeners and every open TCP
        # connection. A query is resolved before the next is read, so the
        # oracle stays simple; it just no longer drops a connection after the
        # first answer.
        def serve_once
          expire_tcp_conns
          ready, = IO.select([@udp_sock, @tcp_sock] + @tcp_conns.keys, nil, nil, select_timeout)
          return unless ready
          ready.each do |io|
            if io.equal?(@udp_sock)
              handle_udp
            elsif io.equal?(@tcp_sock)
              handle_tcp
            elsif @tcp_conns.key?(io)
              serve_tcp_conn(io)
            end
          end
        rescue => e
          @logger.warn("driver.loop_error", error: e.class.name, message: e.message)
        end

        def handle_udp
          packet, from = @udp_sock.recvfrom(4096)
          response_bytes = handle(packet)
          return if response_bytes.nil?
          # Phase 6 spec C-6 (ADR-071): only UDP is cut to the client's buffer.
          # handle decoded the packet already, so this decode cannot fail.
          response_bytes = Pure::Wire.fit_udp(response_bytes, Pure::Wire.decode(packet), @limits)
          @udp_sock.send(response_bytes, 0, from[3], from[1])
        end

        # Accept a TCP client and keep it (Phase 6 spec D-3, ADR-049): it may
        # send any number of queries (RFC 7766 §6.2.3). Over
        # tcp_max_connections the new one is closed, as in the engines.
        def handle_tcp
          conn = @tcp_sock.accept_nonblock(exception: false)
          return if conn == :wait_readable || conn.nil?
          if @tcp_conns.size >= @limits.tcp_max_connections
            close_quietly(conn)
            return
          end
          @tcp_conns[conn] = {buf: +"".b, active_at: monotonic, frame_at: nil}
        end

        # Read what has arrived and answer every complete frame, in order. EOF,
        # a reset, or a frame we cannot answer closes the connection.
        def serve_tcp_conn(conn)
          st = @tcp_conns[conn]
          chunk = conn.read_nonblock(65_535, exception: false)
          return if chunk == :wait_readable
          return drop_tcp_conn(conn) if chunk.nil?
          st[:frame_at] ||= monotonic
          st[:buf] << chunk
          while (packet = take_frame(st))
            response_bytes = handle(packet)
            return drop_tcp_conn(conn) if response_bytes.nil?
            return drop_tcp_conn(conn) unless write_tcp(conn, [response_bytes.bytesize].pack("n") + response_bytes)
            st[:active_at] = monotonic
            st[:frame_at] = st[:buf].empty? ? nil : monotonic
          end
        rescue IOError, SystemCallError
          drop_tcp_conn(conn)
        end

        def take_frame(st)
          buf = st[:buf]
          return nil if buf.bytesize < 2
          length = buf.unpack1("n")
          return nil if buf.bytesize < 2 + length
          packet = buf.byteslice(2, length)
          st[:buf] = buf.byteslice(2 + length, buf.bytesize - 2 - length) || +"".b
          packet
        end

        # The response goes out within tcp_listener_read_timeout_ms, like the
        # rest of the frame (C-1); a client that does not read is dropped.
        def write_tcp(conn, bytes)
          deadline = monotonic + (@limits.tcp_listener_read_timeout_ms / 1000.0)
          until bytes.empty?
            n = conn.write_nonblock(bytes, exception: false)
            if n == :wait_writable
              remaining = deadline - monotonic
              return false if remaining <= 0 || IO.select(nil, [conn], nil, remaining).nil?
              next
            end
            bytes = bytes.byteslice(n, bytes.bytesize - n)
          end
          true
        end

        # Idle past tcp_listener_idle_timeout_ms since the last answer, or a
        # frame left half-sent past tcp_listener_read_timeout_ms: close.
        def expire_tcp_conns
          now = monotonic
          @tcp_conns.select { |_, st| tcp_conn_deadline(st) <= now }.each_key { |conn| drop_tcp_conn(conn) }
        end

        def tcp_conn_deadline(st)
          if st[:frame_at]
            st[:frame_at] + (@limits.tcp_listener_read_timeout_ms / 1000.0)
          else
            st[:active_at] + (@limits.tcp_listener_idle_timeout_ms / 1000.0)
          end
        end

        # Wake for stop at least once a second, and in time to expire a
        # connection.
        def select_timeout
          return 1.0 if @tcp_conns.empty?
          nearest = @tcp_conns.each_value.map { |st| tcp_conn_deadline(st) }.min
          (nearest - monotonic).clamp(0.0, 1.0)
        end

        def drop_tcp_conn(conn)
          @tcp_conns.delete(conn)
          close_quietly(conn)
        end

        def close_quietly(io)
          io.close
        rescue IOError, SystemCallError
          nil
        end

        def handle(packet)
          query = Pure::Wire.decode(packet)
          q = query.questions.first

          if query.header.qd_count != 1
            formerr = Pure::Iterative.fail_response(stub_state(query), :formerr)
            return Pure::Wire.encode(formerr)
          end

          if q.nil?
            return nil
          end

          decision = Pure::Policy.match(@policy_snapshot, q.qname)
          if decision != :allow
            @logger.info("query.blocked", qname: q.qname, qtype: q.qtype, decision: decision.to_s)
            blocked = Pure::Iterative.block_response(query: query, decision: decision)
            return Pure::Wire.encode(blocked)
          end

          if (local = Pure::LocalZones.answer(@local_zones, query))
            return Pure::Wire.encode(local)
          end

          Pure::Wire.encode(resolve(query))
        rescue Pure::Wire::DecodeError => e
          @logger.warn("query.decode_error", error: e.message)
          nil
        rescue => e
          @logger.error("query.error", error: e.class.name, message: e.message)
          nil
        end

        def stub_state(query)
          Pure::Iterative.initial(query: query, limits: @limits, root_hints: @root_hints)
        end

        # @param defer_cache [Boolean] on a miss, do not cache the answer; the
        #   caller does after validating (Phase 6 spec B-5)
        def run_state_machine(state, deadline: nil, defer_cache: false)
          deadline ||= monotonic + (@limits.total_resolve_timeout_ms / 1000.0)
          client_hit = nil
          loop do
            if monotonic > deadline
              return Pure::Iterative.fail_response(state, :servfail)
            end
            action = Pure::Iterative.next_action(state)
            case action.first
            when :cache_lookup
              entry = @cache.get(action[1], now: monotonic)
              entry = nil if entry&.glue? && !action[3] # only sidequeries use glue (ADR-070)
              client_hit = entry unless action[2] # the client's own question, not an internal lookup
              state = Pure::Iterative.apply_cache_hit(state, entry, monotonic)
            when :delegation_lookup
              deleg = Pure::Cache.closest_delegation(@cache, qname: action[1], qclass: Pure::Wire::CLASS_IN, now: monotonic)
              state = Pure::Iterative.apply_delegation(state, deleg)
            when :cache_put
              cache_ns_rrset(action[1], action[2])
              state = Pure::Iterative.apply_cache_put_done(state)
            when :now
              state = Pure::Iterative.apply_clock(state, monotonic)
            when :random_bytes
              state = Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(action[1]))
            when :query_ns
              addr = action[1]
              packet = action[2]
              transport = action[3] || :udp
              bytes = if transport == :tcp
                tcp_send_recv(addr, packet, @limits.upstream_timeout_ms)
              else
                udp_send_recv(addr, packet, @limits.upstream_timeout_ms)
              end
              state = Pure::Iterative.apply_response(state, bytes, addr)
            when :done
              finish_resolution(state, action[1], client_hit, defer_cache)
              return action[1]
            when :fail
              return Pure::Iterative.fail_response(state, action[1])
            else
              raise "unknown effect: #{action.first.inspect}"
            end
          end
        end

        # Phase 5 DoT (ADR-044). Forwarding-mode resolution: serve from cache, else
        # forward to the configured DoT upstreams (ordered fail-over via
        # ForwarderPool), relay the answer to the client, and cache it. Fresh TLS
        # connection per query (the reference driver does not pool). On total
        # upstream failure -> SERVFAIL (no plaintext fallback).
        def run_forwarder(query, defer_cache: false)
          q = query.questions.first
          key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
          if (entry = @cache.get(key, now: monotonic))
            (@run_outcome ||= {})[:hit_state] = entry.dnssec_state if defer_cache
            return Pure::Forwarding.response_from_entry(query, entry, monotonic)
          end
          result = Shared::ForwarderPool.resolve(
            forwarders: @upstream.forwarders, client_query: query, dnssec: dnssec_enabled?,
            send_recv: ->(fwd, packet) { tls_send_recv(fwd, packet, @limits.upstream_timeout_ms) }
          )
          return Pure::Iterative.fail_response_for_query(query, :servfail) if result.nil?
          msg, = result
          relayed = Pure::Forwarding.relay_response(msg, query, max_ttl: @limits.positive_max_ttl)
          if defer_cache
            (@run_outcome ||= {})[:deferred] = true # cached after validation (B-5)
            return relayed
          end
          entry = Shared::CacheWrite.answer_entry(question: q, response: relayed, limits: @limits, now: monotonic)
          @cache.put(key, entry) if entry
          relayed
        end

        # Send `packet` to a DoT forwarder and return the framed response payload
        # (length prefix stripped), or nil on connect/TLS/timeout/short-read so
        # ForwarderPool moves to the next forwarder.
        def tls_send_recv(forwarder, packet, timeout_ms)
          deadline = monotonic + (timeout_ms / 1000.0)
          ctx = Shared::Tls.build_client_context(
            profile: forwarder.profile, auth_name: forwarder.auth_name,
            spki_pins: forwarder.spki_pins, ca_file: forwarder.ca_file
          )
          sock = Socket.tcp(forwarder.address, forwarder.port, connect_timeout: timeout_ms / 1000.0)
          ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
          ssl.sync_close = true
          ssl.hostname = forwarder.auth_name if forwarder.auth_name
          ssl.connect
          Shared::Tls.verify_peer!(ssl, profile: forwarder.profile, auth_name: forwarder.auth_name, spki_pins: forwarder.spki_pins)
          ssl.write([packet.bytesize].pack("n") + packet)
          len = tls_read_n(ssl, 2, deadline)
          return nil unless len
          tls_read_n(ssl, len.unpack1("n"), deadline)
        rescue
          nil
        ensure
          begin
            ssl&.close
          rescue
            nil
          end
        end

        def tls_read_n(ssl, n, deadline)
          buf = +""
          io = ssl.to_io
          while buf.bytesize < n
            chunk = ssl.read_nonblock(n - buf.bytesize, exception: false)
            if chunk.nil?
              return nil # EOF
            elsif chunk == :wait_readable
              remaining = deadline - monotonic
              return nil if remaining <= 0
              return nil unless IO.select([io], nil, nil, remaining)
            elsif chunk == :wait_writable
              remaining = deadline - monotonic
              return nil if remaining <= 0
              return nil unless IO.select(nil, [io], nil, remaining)
            else
              buf << chunk
            end
          end
          buf
        end

        def udp_send_recv(addr, packet, timeout_ms)
          ip, port = unwrap_addr(addr)
          sock = UDPSocket.new(ip.ipv6? ? Socket::AF_INET6 : Socket::AF_INET)
          begin
            # Connected so the kernel drops datagrams not from (ip, port); an
            # unconnected socket accepts a reply from any source (ADR-059).
            sock.connect(ip.to_s, port)
            sock.send(packet, 0)
            ready, = IO.select([sock], nil, nil, timeout_ms / 1000.0)
            return nil unless ready
            data, = sock.recvfrom(4096)
            data
          rescue
            nil
          ensure
            begin
              sock.close
            rescue
              nil
            end
          end
        end

        # TCP fallback for a truncated (TC=1) UDP response (RFC 7766). Resends the
        # identical query over TCP with the DNS-over-TCP 2-byte length framing and
        # returns the response payload (length prefix stripped), or nil on
        # connect/timeout/short-read so the state machine moves to the next NS.
        def tcp_send_recv(addr, packet, timeout_ms)
          ip, port = unwrap_addr(addr)
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (timeout_ms / 1000.0)
          sock = TCPSocket.new(ip.to_s, port)
          sock.write([packet.bytesize].pack("n") + packet)
          len_bytes = tcp_read_n(sock, 2, deadline)
          return nil unless len_bytes
          tcp_read_n(sock, len_bytes.unpack1("n"), deadline)
        rescue
          nil
        ensure
          begin
            sock&.close
          rescue
            nil
          end
        end

        def tcp_read_n(sock, n, deadline)
          buf = +""
          while buf.bytesize < n
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            return nil if remaining <= 0
            ready, = IO.select([sock], nil, nil, remaining)
            return nil unless ready
            chunk = sock.read_nonblock(n - buf.bytesize, exception: false)
            return nil if chunk.nil?
            next if chunk == :wait_readable
            buf << chunk
          end
          buf
        end

        def unwrap_addr(addr)
          if addr.respond_to?(:ip) && addr.respond_to?(:port)
            return [addr.ip, addr.port]
          end
          port = 53
          if @upstream_port_map
            override = @upstream_port_map[addr.to_s]
            port = override if override
          end
          [addr, port]
        end

        def monotonic
          Process.clock_gettime(Process::CLOCK_MONOTONIC)
        end

        # Cache a delegation NS RRset or NS address (A/AAAA) from a :cache_put
        # effect. Positive-only; entry built by Shared::CacheWrite (ADR-031).
        def cache_ns_rrset(key, rrs)
          entry = Shared::CacheWrite.ns_entry(key: key, rrs: rrs, limits: @limits, now: monotonic)
          @cache.put(key, entry) if entry
        end

        # The answer is cached under the client's question, like the other
        # engines; keying it by the CNAME chain's last name (state.qname) was a
        # SyncDriver-only quirk (Phase 6 spec R-22).
        # :done bookkeeping shared with the test harness drivers. A hit is
        # already cached (re-putting it would also drop its dnssec_state); a
        # deferred miss is cached by finalize_dnssec after validation.
        def finish_resolution(state, response, client_hit, defer_cache)
          if client_hit
            (@run_outcome ||= {})[:hit_state] = client_hit.dnssec_state
          elsif defer_cache
            (@run_outcome ||= {})[:deferred] = true
          else
            cache_put_from(state, response)
          end
        end

        def cache_put_from(state, response_message)
          q = state.client_query.questions.first
          key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
          entry = Shared::CacheWrite.answer_entry(
            question: q, response: response_message, limits: @limits, now: monotonic
          )
          @cache.put(key, entry) if entry
        end
      end
    end
  end
end
