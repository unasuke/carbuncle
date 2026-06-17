# frozen_string_literal: true

require "securerandom"
require "socket"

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

          def initialize(engine:)
            @engine = engine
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

            response, ext_meta = run_state_machine(query, dnssec: @engine.dnssec_enabled?)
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
            result = Carbuncle::Resolver::Shared::DnssecValidation.validate(
              response: response, client_query: query, trust_anchors: @engine.trust_anchors,
              now: now, limits: limits,
              resolve_message: ->(name, qtype) { run_state_machine(dnssec_subquery(name, qtype), dnssec: true).first },
              verify: ->(canonical, rrsig, keys) { Carbuncle::Resolver::Pure::DNSSEC.validate_rrset(canonical, rrsig, keys, now, limits: limits) }
            )
            [Carbuncle::Resolver::Shared::DnssecValidation.apply(response, query, result), result.dnssec_state]
          end

          def dnssec_subquery(qname, qtype)
            header = W::Header.new(id: 0, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
              z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0)
            W::Message.new(header: header,
              questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
              answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil)
          end

          def run_state_machine(query, dnssec: false)
            limits = @engine.limits
            state = I.initial(
              query: query, limits: limits, root_hints: @engine.root_hints, qname_minimization: true, dnssec: dnssec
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
                  upstream_addr = unwrap_addr(addr).first.to_s
                  bytes = udp_send_recv(addr, packet, limits.upstream_timeout_ms)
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
            sock.send(packet, 0, ip.to_s, port)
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

          def monotonic
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end
        end
      end
    end
  end
end
