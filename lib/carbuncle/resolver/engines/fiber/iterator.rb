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
            # Phase 5 DoT forwarding connection pool, shared across the
            # per-connection query fibers. ADR-045.
            limits = engine.limits
            @dot_pool = DotPool.new(
              max_conns_per_key: limits.dot_max_conns_per_upstream,
              idle_timeout_ms: limits.dot_idle_timeout_ms
            )
            # Per-authority in-flight cap (Phase 6 spec C-3).
            @fetch_limiter = FetchLimiter.new(limit: limits.per_ns_inflight)
          end

          # @param query [Pure::Wire::Message] decoded client query
          # @return [Array(String, Hash)]
          def handle(query)
            # One deadline for the whole query: the resolution, every CNAME hop
            # and every DNSSEC sub-resolution (Phase 6 spec R-44).
            deadline = monotonic + (@engine.limits.total_resolve_timeout_ms / 1000.0)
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

            # Phase 6 spec B-5 (RFC 4035 §4.7): a question that validated bogus
            # in the last BadCache::TTL_SEC gets the same SERVFAIL + EDE without
            # resolving again. CD=1 asked us not to validate, so it passes.
            if (bad = bad_cache_hit(query))
              @engine.incr(:queries_servfail)
              meta[:cache] = "bad"
              meta[:dnssec_state] = "bogus"
              meta[:rcode] = W::RCODE[:servfail]
              return [W.encode(I.response_skeleton(query, rcode: W::RCODE[:servfail], edns_options: bad.ede)), meta]
            end

            if @engine.dnssec_enabled? && (synth = aggressive_consult(query))
              meta[:cache] = "aggressive"
              meta[:dnssec_state] = "secure"
              meta[:rcode] = synth.header.rcode
              return [W.encode(synth), meta]
            end

            # With DNSSEC on, the leader of a cache miss writes the answer only
            # after validating it (Phase 6 spec B-5): the run returns the
            # coalescing slot as :deferred_key and finalize_dnssec settles it.
            defer = @engine.dnssec_enabled?
            response, ext_meta = if @engine.forwarding?
              run_forwarder(query, defer_cache: defer)
            else
              run_state_machine(query, dnssec: @engine.dnssec_enabled?, deadline: deadline, defer_cache: defer)
            end
            ext_meta = {} unless ext_meta.is_a?(Hash)
            begin
              if @engine.dnssec_enabled?
                response, dnssec_state = finalize_dnssec(query, response, deadline, ext_meta)
                meta[:dnssec_state] = dnssec_state.to_s if dnssec_state
              end
            ensure
              # No-op once finalize_dnssec resolved it; otherwise wake waiters.
              @engine.cache.fail(ext_meta[:deferred_key]) if ext_meta[:deferred_key]
            end
            meta.merge!(ext_meta.except(:deferred_key, :hit_state))
            meta[:rcode] = response.header.rcode if response.respond_to?(:header)
            [W.encode(response), meta]
          rescue => e
            @engine.telemetry_event(:error, "iterator.unexpected_error", {error_class: e.class.name, message: e.message})
            response = I.fail_response_for_query(query, :servfail)
            [W.encode(response), {decision: "refused", cache: "miss", dnssec_state: nil, upstream: nil, rcode: response.header.rcode}]
          end

          # Phase 6 spec B-5 / ADR-069: write the answer cache after validation.
          #   - leader of a miss: secure / insecure are stored with their state;
          #     CD=1 (not validated) as :indeterminate, which a later CD=0 hit
          #     validates; bogus and timeouts are not stored
          #   - an :indeterminate hit that validated: write the verdict back
          #   - bogus: drop any cached copy and remember it in the bad cache
          def store_validated(query, response, result, ext_meta, wall_now)
            q = query.questions.first
            cache = @engine.cache
            key = C::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            state = result.dnssec_state
            verdict = state == :secure || state == :insecure
            limits = @engine.limits
            if (deferred = ext_meta[:deferred_key])
              entry =
                if query.header.cd == 1
                  CW.answer_entry(question: q, response: response, limits: limits, now: monotonic)
                elsif verdict
                  CW.answer_entry(question: q, response: response, limits: limits, now: monotonic,
                    dnssec_state: state, wall_now: wall_now)
                end
              entry ? cache.resolve(deferred, entry) : cache.fail(deferred)
            elsif ext_meta[:hit_state] == :indeterminate && query.header.cd == 0 && verdict
              entry = CW.answer_entry(question: q, response: response, limits: limits, now: monotonic,
                dnssec_state: state, wall_now: wall_now)
              cache.store(key, entry) if entry
            end
            return unless state == :bogus
            cache.delete(key)
            @engine.bad_cache&.insert(key, reason: result.reason, ede: result.ede_options, now: monotonic)
          end

          def bad_cache_hit(query)
            return nil if query.header.cd == 1 || @engine.bad_cache.nil?
            q = query.questions.first
            return nil if q.nil?
            @engine.bad_cache.lookup(C::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass), now: monotonic)
          end

          # Phase 6 spec A-1 / ADR-066: does the trust anchor still validate the
          # live root DNSKEY RRset? Runs in the caller's fiber.
          # @return [Array(Symbol, Hash)] see DnssecValidation.check_anchor
          def check_trust_anchor
            now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
            resolve_message, verify = dnssec_callables(now, monotonic + (@engine.limits.total_resolve_timeout_ms / 1000.0))
            Carbuncle::Resolver::Shared::DnssecValidation.check_anchor(
              resolve_message: resolve_message, verify: verify,
              trust_anchors: @engine.trust_anchors, now: now, limits: @engine.limits
            )
          end

          private

          # DNSSEC 2nd pass (ADR-033): validate via the shared orchestration, fail
          # closed on bogus, set AD on secure. Sub-resolutions (DS/DNSKEY) carry
          # DO=1 and never re-enter this pass; crypto runs synchronously in-fiber.
          # @return [Array(Wire::Message, Symbol)] (response, dnssec_state)
          def finalize_dnssec(query, response, deadline, ext_meta = {})
            rcode = response.header.rcode
            return [response, nil] unless rcode == W::RCODE[:noerror] || rcode == W::RCODE[:nxdomain]
            now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
            limits = @engine.limits
            dv = Carbuncle::Resolver::Shared::DnssecValidation
            hit_state = ext_meta[:hit_state]
            cd = query.header.cd == 1
            result =
              if !cd && (hit_state == :secure || hit_state == :insecure)
                # Stored already validated (B-5): trust the verdict, its TTL is
                # capped by the RRSIGs.
                dv.cached_result(hit_state, query)
              else
                resolve_message, verify = dnssec_callables(now, deadline)
                dv.validate(
                  response: response, client_query: query, trust_anchors: @engine.trust_anchors,
                  now: now, limits: limits, resolve_message: resolve_message, verify: verify
                )
              end
            store_validated(query, response, result, ext_meta, now)
            if result.dnssec_state == :secure && (rcode == W::RCODE[:nxdomain] || negative_noerror?(response))
              dv.aggressive_insert(@engine.aggressive_cache, response, monotonic, limits)
            end
            [dv.apply(response, query, result), result.dnssec_state]
          end

          # The two callables DnssecValidation drives the Chain with. DNSSEC
          # sub-resolutions ask for a specific (name, type) pair (DS, DNSKEY) —
          # QMin's intermediate NS probes are wrong here. The reference
          # SyncDriver already sets qmin=false for resolve_internal; do the same
          # for fiber to keep the chain working in production.
          # @return [Array(Proc, Proc)] [resolve_message, verify]
          # Past `deadline` a fetch answers :timeout (R-44).
          def dnssec_callables(now, deadline)
            limits = @engine.limits
            # Fetches never take a coalescing slot: the client's own leader may
            # hold the slot for this very key until validation ends (asking
            # for a zone's DNSKEY fetches that DNSKEY), and waiting on it
            # would deadlock (Phase 6 B-5 follow-up).
            resolve_message = lambda { |name, qtype|
              next :timeout if monotonic >= deadline
              sub = dnssec_subquery(name, qtype)
              msg = if @engine.forwarding?
                run_forwarder(sub, coalesce: false).first
              else
                run_state_machine(sub, dnssec: true, qname_minimization: false, deadline: deadline, coalesce: false).first
              end
              (monotonic >= deadline) ? :timeout : msg
            }
            verify = ->(canonical, rrsig, keys) { Carbuncle::Resolver::Pure::DNSSEC.validate_rrset(canonical, rrsig, keys, now, limits: limits) }
            [resolve_message, verify]
          end

          # RFC 8198: try local synthesis from validated NSEC/NSEC3 ranges before
          # resolving upstream. Real cache hits take precedence (checked here).
          def aggressive_consult(query)
            q = query.questions.first
            return nil if q.nil?
            key = C::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            hit = @engine.cache.get(key, now: monotonic)
            return nil if hit && !hit.glue?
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

          # @param defer_cache [Boolean] leave the client key's coalescing slot
          #   open and return it as meta[:deferred_key] instead of caching the
          #   answer (the caller validates first, Phase 6 spec B-5)
          # @param coalesce [Boolean] false for DNSSEC fetches: read the cache
          #   without joining or opening a coalescing slot, and store the
          #   answer directly
          def run_state_machine(query, dnssec: false, qname_minimization: true, deadline: nil, defer_cache: false, coalesce: true)
            limits = @engine.limits
            state = I.initial(
              query: query, limits: limits, root_hints: @engine.root_hints, qname_minimization: qname_minimization, dnssec: dnssec
            )
            deadline ||= monotonic + (limits.total_resolve_timeout_ms / 1000.0)
            cache = @engine.cache
            key = C::Key.new(name_lc: state.qname, qtype: state.qtype, qclass: state.qclass)
            succeeded = false
            cache_outcome = "miss"
            upstream_addr = nil
            hit_state = nil
            leader = false # owns the coalescing slot for `key`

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
                  accept_glue = action[3]
                  now = monotonic
                  if internal
                    # Internal sub-resolution / CNAME-target lookup: read-only,
                    # no coalescing, not counted in client cache stats. Only a
                    # sidequery may use glue (ADR-070).
                    hit = cache.get(cache_key, now: now)
                    hit = nil if hit&.glue? && !accept_glue
                    state = I.apply_cache_hit(state, hit, now)
                    next
                  end
                  unless coalesce
                    hit = cache.get(cache_key, now: now)
                    hit = nil if hit&.glue?
                    cache_outcome = hit ? "hit" : "miss"
                    hit_state = hit&.dnssec_state
                    state = I.apply_cache_hit(state, hit, now)
                    next
                  end
                  result = cache.lookup(cache_key, now: now)
                  case result.first
                  when :hit
                    @engine.incr(:cache_hits)
                    cache_outcome = "hit"
                    hit_state = result[1].dnssec_state
                    state = I.apply_cache_hit(state, result[1], now)
                  when :wait
                    drained = wait_for_leader(result[1], deadline)
                    if drained.first == :resolved
                      @engine.incr(:cache_hits)
                      cache_outcome = "coalesced"
                      hit_state = drained[1].dnssec_state
                      state = I.apply_cache_hit(state, drained[1], now)
                    else
                      @engine.incr(:queries_servfail)
                      return [I.fail_response_for_query(query, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                    end
                  when :iterate
                    @engine.incr(:cache_misses)
                    cache_outcome = "miss"
                    leader = true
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
                  # C-3: at most per_ns_inflight queries to this IP at once.
                  # A slot that stays taken for upstream_timeout_ms (or the rest
                  # of the query's time) means the server is swamped: count it
                  # as a failure and let the state machine try the next one.
                  wait = [limits.upstream_timeout_ms / 1000.0, deadline - monotonic].min
                  bytes = @fetch_limiter.with_slot(upstream_addr, wait) do
                    if (adot = @engine.adot)
                      # RFC 9539 (ADoT spec §6.1): DoT when the server is known to
                      # take it, Do53 otherwise; nil only when Do53 failed too.
                      adot.send_recv(addr, packet, transport) { |t| do53_send_recv(addr, packet, t) }
                    else
                      do53_send_recv(addr, packet, transport)
                    end
                  end
                  bytes = nil if bytes == FetchLimiter::BUSY
                  state = I.apply_response(state, bytes, addr)
                when :done
                  succeeded = true
                  # Only the leader of a miss owns the key; a hit is already
                  # cached (re-putting it would also forget its dnssec_state).
                  if cache_outcome == "miss"
                    entry_for = -> { CW.answer_entry(question: query.questions.first, response: action[1], limits: limits, now: monotonic) }
                    if !leader
                      entry = entry_for.call
                      cache.store(key, entry) if entry
                    elsif defer_cache
                      return [action[1], {cache: cache_outcome, upstream: upstream_addr, deferred_key: key}]
                    else
                      cache.resolve(key, entry_for.call)
                    end
                  end
                  return [action[1], {cache: cache_outcome, upstream: upstream_addr, hit_state: hit_state}]
                when :fail
                  @engine.incr(:queries_servfail) if action[1] == :servfail
                  return [I.fail_response(state, action[1]), {cache: cache_outcome, upstream: upstream_addr}]
                else
                  return [I.fail_response(state, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                end
              end
            ensure
              # Drain any coalescing waiters if we bailed without resolving the
              # client key (timeout / servfail / exception). Only the slot's
              # owner may: a non-coalescing fetch would fail someone else's.
              cache.fail(key) if leader && !succeeded
            end
          end

          # Phase 5 DoT (ADR-044) forwarding-mode resolution. Coalesces on the
          # client key via Fiber::Cache (same primitive as run_state_machine),
          # forwards on a miss via ForwarderPool over the pooled DoT transport,
          # relays + caches the answer. Returns [response, {cache:, upstream:}]
          # — the same contract as run_state_machine.
          def run_forwarder(query, defer_cache: false, coalesce: true)
            q = query.questions.first
            key = C::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            cache = @engine.cache
            return forward_uncoalesced(query, key) unless coalesce
            result = cache.lookup(key, now: monotonic)
            case result.first
            when :hit
              @engine.incr(:cache_hits)
              return [FWD.response_from_entry(query, result[1], monotonic), {cache: "hit", upstream: nil, hit_state: result[1].dnssec_state}]
            when :wait
              drained = wait_for_leader(result[1], monotonic + (@engine.limits.total_resolve_timeout_ms / 1000.0))
              if drained.first == :resolved
                @engine.incr(:cache_hits)
                return [FWD.response_from_entry(query, drained[1], monotonic), {cache: "coalesced", upstream: nil, hit_state: drained[1].dnssec_state}]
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
                send_recv: ->(fwd, packet) { tls_send_recv(fwd, packet) }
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
              relayed = FWD.relay_response(msg, query, max_ttl: @engine.limits.positive_max_ttl)
              succeeded = true
              return [relayed, {cache: "miss", upstream: upstream_addr, deferred_key: key}] if defer_cache
              entry = CW.answer_entry(question: q, response: relayed, limits: @engine.limits, now: monotonic)
              cache.resolve(key, entry)
              [relayed, {cache: "miss", upstream: upstream_addr}]
            ensure
              cache.fail(key) unless succeeded
            end
          end

          # A DNSSEC fetch in forwarding mode: read the cache, forward on a
          # miss and store the answer, without coalescing (see dnssec_callables).
          def forward_uncoalesced(query, key)
            q = query.questions.first
            cache = @engine.cache
            hit = cache.get(key, now: monotonic)
            return [FWD.response_from_entry(query, hit, monotonic), {cache: "hit", upstream: nil}] if hit && !hit.glue?
            fp = FP.resolve(
              forwarders: @engine.forwarders, client_query: query, dnssec: @engine.dnssec_enabled?,
              send_recv: ->(fwd, packet) { tls_send_recv(fwd, packet) }
            )
            return [I.fail_response_for_query(query, :servfail), {cache: "miss", upstream: nil}] if fp.nil?
            msg, fwd = fp
            relayed = FWD.relay_response(msg, query, max_ttl: @engine.limits.positive_max_ttl)
            entry = CW.answer_entry(question: q, response: relayed, limits: @engine.limits, now: monotonic)
            cache.store(key, entry) if entry
            [relayed, {cache: "miss", upstream: fwd.address}]
          end

          # Wait for a coalescing leader, but no longer than `deadline`: a
          # leader that never settles must not pin its followers forever.
          # @return [Array] [:resolved, entry] or [:failed]
          def wait_for_leader(cond, deadline)
            remaining = deadline - monotonic
            return [:failed] if remaining <= 0
            Async::Task.current.with_timeout(remaining) { cond.wait }
          rescue Async::TimeoutError
            [:failed]
          end

          def forward_query_event(query, forwarder)
            q = query.questions.first
            payload = {forwarder_addr: forwarder.address, qtype: q.qtype, transport: :tls, profile: forwarder.profile}
            payload[:qname] = q.qname if @engine.query_log == :full
            @engine.log(:debug, "iterator.forward_query", **payload)
          end

          # Send `packet` to a DoT forwarder over a pooled TLS connection and
          # return the framed response payload (length prefix stripped), or nil on
          # any failure so ForwarderPool moves to the next forwarder. ADR-045.
          # The handshake is bounded by dot_handshake_timeout_ms, the exchange by
          # upstream_timeout_ms.
          def tls_send_recv(forwarder, packet)
            limits = @engine.limits
            result = @dot_pool.query(forwarder, packet,
              handshake_timeout_ms: limits.dot_handshake_timeout_ms,
              query_timeout_ms: limits.upstream_timeout_ms)
            dot_handshake_ok_event(forwarder, result) if result.new_connection
            case result.kind
            when :ok
              result.bytes
            when :connect_refused, :connect_timeout
              dot_handshake_fail_event(forwarder, "connect", result.error)
              nil
            when :handshake, :handshake_timeout, :verify
              dot_handshake_fail_event(forwarder, result.kind.to_s, result.error)
              nil
            else
              dot_query_fail_event(forwarder, result.error)
              nil
            end
          end

          # Phase 5 DoT observability. The up-path handshake/query/failover sites
          # otherwise swallow every failure silently (a dead or misconfigured
          # upstream just yields nil and ForwarderPool moves on), leaving no way
          # to tell why forwarding degraded in production. These emit structured
          # events at the moment of failure; success is debug-only.
          def dot_handshake_ok_event(forwarder, result)
            @engine.observe_dot("iterator_handshake_ok")
            @engine.log(:debug, "iterator.dot_handshake_ok",
              forwarder_addr: forwarder.address, port: forwarder.port,
              tls_version: result.tls_version, cipher: result.cipher, profile: forwarder.profile)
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

          def do53_send_recv(addr, packet, transport)
            timeout_ms = @engine.limits.upstream_timeout_ms
            if transport == :tcp
              @engine.incr(:queries_tcp_fallback)
              tcp_send_recv(addr, packet, timeout_ms)
            else
              udp_send_recv(addr, packet, timeout_ms)
            end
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
