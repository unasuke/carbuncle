# frozen_string_literal: true

require "securerandom"
require "socket"
require "openssl"
require "async"
require "async/semaphore"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 3 spec §6.3 — the FiberEngine effect-loop driver (the 4th
        # driver, after SyncDriver / SmartDriver / RactorEngine Iterator).
        #
        # Same shape as Reference::SyncDriver#run_state_machine, with three
        # differences: (1) upstream UDP is driven under the fiber scheduler
        # (IO#wait_readable yields cooperatively), (2) the client-query cache
        # lookup goes through Fiber::Cache coalescing, and (3) it counts the
        # same stats keys the RactorEngine exposes. qname minimization is on
        # (production parity with the RactorEngine).
        #
        # `handle(query)` takes an already-decoded Wire::Message (the Listener
        # decodes, mirroring the RactorEngine split) and returns
        # [response_bytes, meta]. meta carries decision / cache / dnssec_state /
        # upstream / rcode for the Listener's telemetry row.
        class Iterator
          W = Carbuncle::Resolver::Pure::Wire
          P = Carbuncle::Resolver::Pure::Policy
          I = Carbuncle::Resolver::Pure::Iterative
          C = Carbuncle::Resolver::Pure::Cache
          CW = Carbuncle::Resolver::Shared::CacheWrite
          FWD = Carbuncle::Resolver::Pure::Forwarding
          FP = Carbuncle::Resolver::Shared::ForwarderPool
          TLS = Carbuncle::Resolver::Shared::Tls
          LZ = Carbuncle::Resolver::Pure::LocalZones

          def initialize(engine:)
            @engine = engine
            # Phase 5 DoT connection pool (per (address, port)); shared across the
            # per-connection query fibers, guarded by an Async::Semaphore so at
            # most dot_max_conns_per_upstream connections exist and each carries
            # one in-flight query at a time (no pipelining in v1). ADR-045.
            @dot_sems = {}      # key => Async::Semaphore
            @dot_idle = {}      # key => Array<[ssl, last_used_monotonic]>
            @dot_contexts = {}  # key => OpenSSL::SSL::SSLContext (built once)
          end

          # @param query [Pure::Wire::Message] decoded client query
          # @return [Array(String, Hash)]
          def handle(query)
            @engine.incr(:queries_received)
            meta = {decision: "allow", cache: "miss", dnssec_state: nil, upstream: nil, rcode: 0}
            q = query.questions.first

            if query.header.qd_count != 1 || q.nil?
              @engine.incr(:queries_servfail)
              response = I.fail_response_for_query(query, :formerr)
              meta[:decision] = "refused"
              meta[:rcode] = response.header.rcode
              return [W.encode(response), meta]
            end

            decision = P.match(@engine.policy_snapshot, q.qname)
            if decision != :allow
              @engine.incr(:queries_blocked)
              blocked = I.block_response(query: query, decision: decision)
              meta[:decision] = decision.to_s
              meta[:rcode] = blocked.header.rcode
              return [W.encode(blocked), meta]
            end

            # RFC 6303 (ADR-060): answered before the cache, upstream and the
            # DNSSEC pass, and in forwarding mode too — the point is that these
            # names never leave the resolver.
            if (local = LZ.answer(@engine.local_zones, query))
              meta[:cache] = "local"
              meta[:rcode] = local.header.rcode
              return [W.encode(local), meta]
            end

            if @engine.dnssec_enabled? && (synth = aggressive_consult(query))
              meta[:cache] = "aggressive"
              meta[:dnssec_state] = "secure"
              meta[:rcode] = synth.header.rcode
              return [W.encode(synth), meta]
            end

            response, ext_meta = if @engine.forwarding?
              run_forwarder(query)
            else
              run_state_machine(query, dnssec: @engine.dnssec_enabled?)
            end
            meta.merge!(ext_meta) if ext_meta.is_a?(Hash)
            if @engine.dnssec_enabled?
              response, dnssec_state = finalize_dnssec(query, response)
              meta[:dnssec_state] = dnssec_state.to_s if dnssec_state
            end
            meta[:rcode] = response.header.rcode if response.respond_to?(:header)
            [W.encode(response), meta]
          rescue => e
            @engine.telemetry_event(:error, "iterator.unexpected_error", {error_class: e.class.name, message: e.message})
            response = I.fail_response_for_query(query, :servfail)
            [W.encode(response), {decision: "refused", cache: "miss", dnssec_state: nil, upstream: nil, rcode: response.header.rcode}]
          end

          private

          # DNSSEC 2nd pass (ADR-033): validate via the shared orchestration, fail
          # closed on bogus, set AD on secure. Sub-resolutions (DS/DNSKEY) carry
          # DO=1 and never re-enter this pass; crypto runs synchronously in-fiber.
          # @return [Array(Wire::Message, Symbol)] (response, dnssec_state)
          def finalize_dnssec(query, response)
            rcode = response.header.rcode
            return [response, nil] unless rcode == W::RCODE[:noerror] || rcode == W::RCODE[:nxdomain]
            now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
            limits = @engine.limits
            dv = Carbuncle::Resolver::Shared::DnssecValidation
            result = dv.validate(
              response: response, client_query: query, trust_anchors: @engine.trust_anchors,
              now: now, limits: limits,
              # DNSSEC sub-resolutions ask for a specific (name, type) pair (DS,
              # DNSKEY) — QMin's intermediate NS probes are wrong here. The
              # reference SyncDriver already sets qmin=false for resolve_internal;
              # do the same for fiber to keep the chain working in production.
              resolve_message: lambda { |name, qtype|
                sub = dnssec_subquery(name, qtype)
                (@engine.forwarding? ? run_forwarder(sub) : run_state_machine(sub, dnssec: true, qname_minimization: false)).first
              },
              verify: ->(canonical, rrsig, keys) { Carbuncle::Resolver::Pure::DNSSEC.validate_rrset(canonical, rrsig, keys, now, limits: limits) }
            )
            if result.dnssec_state == :secure && (rcode == W::RCODE[:nxdomain] || negative_noerror?(response))
              dv.aggressive_insert(@engine.aggressive_cache, response, monotonic, limits)
            end
            [dv.apply(response, query, result), result.dnssec_state]
          end

          # RFC 8198: try local synthesis from validated NSEC/NSEC3 ranges before
          # resolving upstream. Real cache hits take precedence (checked here).
          def aggressive_consult(query)
            q = query.questions.first
            return nil if q.nil?
            key = C::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            return nil if @engine.cache.get(key, now: monotonic)
            kind = @engine.aggressive_cache.synthesize(q.qname.downcase, q.qtype, q.qclass, monotonic, limits: @engine.limits)
            return nil unless kind
            soa = @engine.aggressive_cache.negative_soa(q.qname.downcase, monotonic)
            Carbuncle::Resolver::Shared::DnssecValidation.synthesize_negative(query, kind, soa)
          end

          def negative_noerror?(response)
            response.header.rcode == W::RCODE[:noerror] &&
              response.answers.none? { |rr| !rr.is_a?(W::DnssecRR::RRSIG) }
          end

          def dnssec_subquery(qname, qtype)
            header = W::Header.new(id: 0, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
              z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0)
            W::Message.new(header: header,
              questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
              answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil)
          end

          def run_state_machine(query, dnssec: false, qname_minimization: true)
            limits = @engine.limits
            state = I.initial(
              query: query, limits: limits, root_hints: @engine.root_hints, qname_minimization: qname_minimization, dnssec: dnssec
            )
            deadline = monotonic + (limits.total_resolve_timeout_ms / 1000.0)
            cache = @engine.cache
            key = C::Key.new(name_lc: state.qname, qtype: state.qtype, qclass: state.qclass)
            succeeded = false
            cache_outcome = "miss"
            upstream_addr = nil

            begin
              loop do
                if monotonic > deadline
                  @engine.incr(:queries_servfail)
                  return [I.fail_response(state, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                end

                action = I.next_action(state)
                case action.first
                when :cache_lookup
                  cache_key = action[1]
                  internal = action[2]
                  now = monotonic
                  if internal
                    # Internal sub-resolution / CNAME-target lookup: read-only,
                    # no coalescing, not counted in client cache stats.
                    state = I.apply_cache_hit(state, cache.get(cache_key, now: now), now)
                    next
                  end
                  result = cache.lookup(cache_key, now: now)
                  case result.first
                  when :hit
                    @engine.incr(:cache_hits)
                    cache_outcome = "hit"
                    state = I.apply_cache_hit(state, result[1], now)
                  when :wait
                    drained = result[1].wait
                    if drained.first == :resolved
                      @engine.incr(:cache_hits)
                      cache_outcome = "coalesced"
                      state = I.apply_cache_hit(state, drained[1], now)
                    else
                      @engine.incr(:queries_servfail)
                      return [I.fail_response_for_query(query, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                    end
                  when :iterate
                    @engine.incr(:cache_misses)
                    cache_outcome = "miss"
                    state = I.apply_cache_hit(state, nil, now)
                  end
                when :delegation_lookup
                  deleg = cache.closest_delegation(qname: action[1], qclass: W::CLASS_IN, now: monotonic)
                  state = I.apply_delegation(state, deleg)
                when :cache_put
                  entry = CW.ns_entry(key: action[1], rrs: action[2], limits: limits, now: monotonic)
                  cache.store(action[1], entry) if entry
                  state = I.apply_cache_put_done(state)
                when :now
                  state = I.apply_clock(state, monotonic)
                when :random_bytes
                  state = I.apply_random_bytes(state, SecureRandom.bytes(action[1]))
                when :query_ns
                  addr = action[1]
                  packet = action[2]
                  transport = action[3] || :udp
                  upstream_addr = unwrap_addr(addr).first.to_s
                  bytes = if transport == :tcp
                    @engine.incr(:queries_tcp_fallback)
                    tcp_send_recv(addr, packet, limits.upstream_timeout_ms)
                  else
                    udp_send_recv(addr, packet, limits.upstream_timeout_ms)
                  end
                  state = I.apply_response(state, bytes, addr)
                when :done
                  succeeded = true
                  entry = CW.answer_entry(question: query.questions.first, response: action[1], limits: limits, now: monotonic)
                  cache.resolve(key, entry)
                  return [action[1], {cache: cache_outcome, upstream: upstream_addr}]
                when :fail
                  @engine.incr(:queries_servfail) if action[1] == :servfail
                  return [I.fail_response(state, action[1]), {cache: cache_outcome, upstream: upstream_addr}]
                else
                  return [I.fail_response(state, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                end
              end
            ensure
              # Drain any coalescing waiters if we bailed without resolving the
              # client key (timeout / servfail / exception).
              cache.fail(key) unless succeeded
            end
          end

          # Phase 5 DoT (ADR-044) forwarding-mode resolution. Coalesces on the
          # client key via Fiber::Cache (same primitive as run_state_machine),
          # forwards on a miss via ForwarderPool over the pooled DoT transport,
          # relays + caches the answer. Returns [response, {cache:, upstream:}]
          # — the same contract as run_state_machine.
          def run_forwarder(query)
            q = query.questions.first
            key = C::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            cache = @engine.cache
            result = cache.lookup(key, now: monotonic)
            case result.first
            when :hit
              @engine.incr(:cache_hits)
              return [FWD.response_from_entry(query, result[1], monotonic), {cache: "hit", upstream: nil}]
            when :wait
              drained = result[1].wait
              if drained.first == :resolved
                @engine.incr(:cache_hits)
                return [FWD.response_from_entry(query, drained[1], monotonic), {cache: "coalesced", upstream: nil}]
              end
              @engine.incr(:queries_servfail)
              return [I.fail_response_for_query(query, :servfail), {cache: "miss", upstream: nil}]
            end

            # :iterate — this fiber is the leader; resolve then drain waiters.
            succeeded = false
            begin
              @engine.incr(:cache_misses)
              fp = FP.resolve(
                forwarders: @engine.forwarders, client_query: query, dnssec: @engine.dnssec_enabled?,
                send_recv: ->(fwd, packet) { tls_send_recv(fwd, packet, @engine.limits.upstream_timeout_ms) }
              )
              if fp.nil?
                @engine.incr(:queries_servfail)
                dot_all_failed_event
                return [I.fail_response_for_query(query, :servfail), {cache: "miss", upstream: nil}]
              end
              msg, fwd = fp
              upstream_addr = fwd.address
              @engine.incr(:queries_forwarded)
              forward_query_event(query, fwd)
              relayed = FWD.relay_response(msg, query)
              entry = CW.answer_entry(question: q, response: relayed, limits: @engine.limits, now: monotonic)
              cache.resolve(key, entry)
              succeeded = true
              [relayed, {cache: "miss", upstream: upstream_addr}]
            ensure
              cache.fail(key) unless succeeded
            end
          end

          def forward_query_event(query, forwarder)
            q = query.questions.first
            payload = {forwarder_addr: forwarder.address, qtype: q.qtype, transport: :tls, profile: forwarder.profile}
            payload[:qname] = q.qname if @engine.query_log == :full
            @engine.log(:debug, "iterator.forward_query", **payload)
          end

          # Send `packet` to a DoT forwarder over a pooled TLS connection and
          # return the framed response payload (length prefix stripped), or nil on
          # any failure so ForwarderPool moves to the next forwarder. One in-flight
          # query per connection; up to dot_max_conns_per_upstream connections per
          # (address, port), guarded by an Async::Semaphore. ADR-045.
          def tls_send_recv(forwarder, packet, timeout_ms)
            key = dot_key(forwarder)
            sem = (@dot_sems[key] ||= Async::Semaphore.new(@engine.limits.dot_max_conns_per_upstream))
            sem.acquire do
              ssl = take_idle(key) || dot_open(forwarder, timeout_ms)
              next nil if ssl.nil?
              keep = false
              begin
                bytes = dot_query(ssl, packet, timeout_ms)
                dot_query_fail_event(forwarder, nil) if bytes.nil?
                keep = !bytes.nil?
                bytes
              rescue => e
                dot_query_fail_event(forwarder, e)
                nil
              ensure
                keep ? stash_idle(key, ssl) : close_ssl(ssl)
              end
            end
          end

          # Phase 5 DoT observability. The up-path handshake/query/failover sites
          # otherwise swallow every failure silently (a dead or misconfigured
          # upstream just yields nil and ForwarderPool moves on), leaving no way
          # to tell why forwarding degraded in production. These emit structured
          # events at the moment of failure; success is debug-only.
          def dot_handshake_ok_event(forwarder, ssl)
            @engine.observe_dot("iterator_handshake_ok")
            @engine.log(:debug, "iterator.dot_handshake_ok",
              forwarder_addr: forwarder.address, port: forwarder.port,
              tls_version: ssl.ssl_version, cipher: ssl.cipher&.first, profile: forwarder.profile)
          end

          def dot_handshake_fail_event(forwarder, reason, error)
            @engine.observe_dot("iterator_handshake_fail")
            payload = {forwarder_addr: forwarder.address, port: forwarder.port, profile: forwarder.profile, reason: reason}
            if error
              payload[:error_class] = error.class.name
              payload[:message] = error.message
            end
            @engine.log(:warn, "iterator.dot_handshake_fail", **payload)
          end

          # Post-handshake read/write failure (connection dropped mid-query, short
          # read, timeout). `error` nil means the transport returned no bytes
          # without raising.
          def dot_query_fail_event(forwarder, error)
            @engine.observe_dot("iterator_query_fail")
            payload = {forwarder_addr: forwarder.address, port: forwarder.port, reason: error ? "exception" : "no_response"}
            payload[:error_class] = error.class.name if error
            @engine.log(:warn, "iterator.dot_query_fail", **payload)
          end

          # Every configured forwarder failed transport → the client gets SERVFAIL.
          # qname is intentionally omitted (upstream-focused event; no client PII).
          def dot_all_failed_event
            @engine.observe_dot("iterator_all_failed")
            @engine.log(:warn, "iterator.dot_all_failed", forwarders_tried: @engine.forwarders.size)
          end

          def dot_key(forwarder)
            [forwarder.address, forwarder.port]
          end

          def dot_context(forwarder)
            @dot_contexts[dot_key(forwarder)] ||= TLS.build_client_context(
              profile: forwarder.profile, auth_name: forwarder.auth_name,
              spki_pins: forwarder.spki_pins, ca_file: forwarder.ca_file
            )
          end

          # Take a live, non-expired idle connection for `key`, discarding any that
          # are closed or past dot_idle_timeout_ms.
          def take_idle(key)
            list = @dot_idle[key]
            return nil if list.nil? || list.empty?
            idle_ms = @engine.limits.dot_idle_timeout_ms
            now = monotonic
            while (pair = list.shift)
              ssl, last = pair
              if ssl_dead?(ssl) || (now - last) * 1000.0 > idle_ms
                close_ssl(ssl)
                next
              end
              return ssl
            end
            nil
          end

          def stash_idle(key, ssl)
            return close_ssl(ssl) if ssl_dead?(ssl)
            (@dot_idle[key] ||= []) << [ssl, monotonic]
          end

          def ssl_dead?(ssl)
            ssl.nil? || (ssl.respond_to?(:closed?) && ssl.closed?)
          end

          def close_ssl(ssl)
            ssl&.close
          rescue
            nil
          end

          # Open + handshake a DoT connection cooperatively (connect_nonblock loop
          # yields to the reactor). Returns the verified SSLSocket or nil.
          def dot_open(forwarder, timeout_ms)
            deadline = monotonic + (timeout_ms / 1000.0)
            ctx = dot_context(forwarder)
            sock = begin
              Socket.tcp(forwarder.address, forwarder.port, connect_timeout: timeout_ms / 1000.0)
            rescue => e
              dot_handshake_fail_event(forwarder, "connect", e)
              return nil
            end
            ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
            ssl.sync_close = true
            ssl.hostname = forwarder.auth_name if forwarder.auth_name
            begin
              ssl.connect_nonblock
            rescue IO::WaitReadable
              r = deadline - monotonic
              return dot_handshake_timeout(forwarder, ssl, sock) if r <= 0 || !sock.wait_readable(r)
              retry
            rescue IO::WaitWritable
              r = deadline - monotonic
              return dot_handshake_timeout(forwarder, ssl, sock) if r <= 0 || !sock.wait_writable(r)
              retry
            rescue => e
              dot_handshake_fail_event(forwarder, "handshake", e)
              return close_and_nil(ssl, sock)
            end
            begin
              TLS.verify_peer!(ssl, profile: forwarder.profile, auth_name: forwarder.auth_name, spki_pins: forwarder.spki_pins)
            rescue => e
              dot_handshake_fail_event(forwarder, "verify", e)
              return close_and_nil(ssl, sock)
            end
            dot_handshake_ok_event(forwarder, ssl)
            ssl
          end

          def dot_handshake_timeout(forwarder, ssl, sock)
            dot_handshake_fail_event(forwarder, "handshake_timeout", nil)
            close_and_nil(ssl, sock)
          end

          def close_and_nil(ssl, sock)
            if ssl
              close_ssl(ssl)
            elsif sock
              begin
                sock.close
              rescue
                nil
              end
            end
            nil
          end

          def dot_query(ssl, packet, timeout_ms)
            deadline = monotonic + (timeout_ms / 1000.0)
            ssl.write([packet.bytesize].pack("n") + packet)
            len = ssl_read_n(ssl, 2, deadline)
            return nil unless len
            ssl_read_n(ssl, len.unpack1("n"), deadline)
          end

          # Cooperative exact-n read from an SSLSocket: yields to the reactor via
          # the underlying IO between partial reads. Returns nil on EOF/timeout.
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

          def unwrap_addr(addr)
            if addr.respond_to?(:ip) && addr.respond_to?(:port)
              [addr.ip, addr.port]
            else
              [addr, 53]
            end
          end

          # UDP send + receive under the fiber scheduler. IO#wait_readable yields
          # to the reactor so other query fibers run concurrently.
          def udp_send_recv(addr, packet, timeout_ms)
            ip, port = unwrap_addr(addr)
            sock = UDPSocket.new(ip.ipv6? ? Socket::AF_INET6 : Socket::AF_INET)
            # Connected so the kernel drops datagrams not from (ip, port); an
            # unconnected socket accepts a reply from any source (ADR-059).
            sock.connect(ip.to_s, port)
            sock.send(packet, 0)
            return nil unless sock.wait_readable(timeout_ms / 1000.0)
            data, = sock.recvfrom(4096)
            data
          rescue
            nil
          ensure
            begin
              sock&.close
            rescue
              nil
            end
          end

          # TCP fallback for a truncated (TC=1) UDP response (RFC 7766). Sends the
          # identical query packet over TCP using the DNS-over-TCP 2-byte length
          # prefix framing (same as the inbound listener) and returns the response
          # payload bytes (length prefix stripped) for apply_response to decode.
          # Returns nil on connect/timeout/short-read so the state machine falls
          # back to the next NS. Runs under the fiber scheduler: Socket.tcp yields
          # on connect, wait_readable yields on read.
          def tcp_send_recv(addr, packet, timeout_ms)
            ip, port = unwrap_addr(addr)
            deadline = monotonic + (timeout_ms / 1000.0)
            sock = Socket.tcp(ip.to_s, port, connect_timeout: timeout_ms / 1000.0)
            sock.write([packet.bytesize].pack("n") + packet)
            len_bytes = read_n(sock, 2, deadline)
            return nil unless len_bytes
            read_n(sock, len_bytes.unpack1("n"), deadline)
          rescue
            nil
          ensure
            begin
              sock&.close
            rescue
              nil
            end
          end

          # Read exactly n bytes before the monotonic deadline, yielding to the
          # reactor between partial reads. Returns nil on timeout/EOF.
          def read_n(sock, n, deadline)
            buf = +""
            while buf.bytesize < n
              remaining = deadline - monotonic
              return nil if remaining <= 0
              return nil unless sock.wait_readable(remaining)
              chunk = sock.read_nonblock(n - buf.bytesize, exception: false)
              return nil if chunk.nil?         # EOF before n bytes
              next if chunk == :wait_readable  # spurious wakeup; retry
              buf << chunk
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
