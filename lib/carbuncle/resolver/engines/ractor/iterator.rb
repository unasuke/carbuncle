# frozen_string_literal: true

require "securerandom"
require "socket"
require "openssl"

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.4 / §6.9 / §6.12 / §6.15.
        # Iterator Ractor — wraps Pure::Iterative + WorkerLocalCache + the
        # outbound UDP socket. One Iterator services one ResolveRequest at a
        # time (matching the Listener's 1 socket 1 Ractor serial design, Q2).
        #
        # Inbound messages:
        #   ResolveRequest                        → resolve and reply to Listener
        #   [:snapshot, new_snapshot]             → swap policy snapshot
        #   [:wl_cache_flush]                     → reset worker-local LRU
        #   :stop                                 → exit
        #
        # Outbound messages (per request):
        #   to Cache:    [:get,key,self], [:put,key,entry], [:iterate_failed,key]
        #   to FetchLim: [:acquire,addr,self], [:release,addr]
        #   to Telemetry [:increment, key], [:event, level, name, payload]
        #   to Listener  ResolveReply
        module Iterator
          # @return [::Ractor]
          def self.spawn(id:, limits:, root_hints:, cache:, fetch_limiter:, telemetry:, initial_snapshot:, wl_capacity: 1000, validators: [].freeze, trust_anchors: nil, forwarders: [].freeze, local_zones: Carbuncle::Resolver::Pure::LocalZones::DEFAULT)
            ::Ractor.new(id, limits, root_hints, cache, fetch_limiter, telemetry, initial_snapshot, wl_capacity, validators, trust_anchors, forwarders, local_zones, name: "iterator-#{id}") do |iter_id, lim, hints, cache_r, fl_r, tel_r, snap, wl_cap, validator_ractors, anchors, fwds, lzones|
              snapshot = snap
              wl_cache = Carbuncle::Resolver::Engines::Ractor::WorkerLocalCache.new(capacity: wl_cap)
              # RFC 8198 aggressive negative cache, worker-local like wl_cache
              # (each Iterator builds its own; a miss just goes upstream). Only
              # created when DNSSEC validation is on.
              agg_cache = (anchors && !anchors.empty?) ? Carbuncle::Resolver::Pure::DNSSEC::AggressiveCache.new(capacity: 10_000) : nil
              # Mutable listener_id => Ractor map; populated by the Engine
              # via [:register_listener, id, ractor] messages after spawn.
              listener_pool = {}

              loop do
                msg = ::Ractor.receive
                break if msg == :stop
                case msg
                when Carbuncle::Resolver::Engines::Ractor::Messages::ResolveRequest
                  reply_bytes, meta = ::Carbuncle::Resolver::Engines::Ractor::Iterator.handle_request(msg, snapshot, wl_cache, lim, hints, cache_r, fl_r, tel_r, validator_ractors, anchors, agg_cache, fwds, lzones)
                  listener = listener_pool[msg.listener_id]
                  if listener
                    listener << Carbuncle::Resolver::Engines::Ractor::Messages::ResolveReply.new(
                      listener_id: msg.listener_id,
                      correlation_id: msg.correlation_id,
                      response_bytes: reply_bytes,
                      decision: meta[:decision],
                      cache: meta[:cache],
                      dnssec_state: meta[:dnssec_state],
                      upstream: meta[:upstream],
                      rcode: meta[:rcode]
                    )
                  end
                when Array
                  case msg.first
                  when :snapshot
                    snapshot = msg[1]
                  when :wl_cache_flush
                    wl_cache.flush!
                  when :register_listener
                    _, lid, ractor = msg
                    listener_pool[lid] = ractor
                  when :unregister_listener
                    listener_pool.delete(msg[1])
                  end
                end
              end
            end
          end

          # @return [Array(String, Hash)] (encoded response bytes, meta Hash)
          #   meta carries decision / cache / dnssec_state / upstream / rcode
          #   for the Listener to build the telemetry row.
          def self.handle_request(req, snapshot, wl_cache, limits, root_hints, cache_r, fl_r, tel_r, validators = [].freeze, trust_anchors = nil, agg_cache = nil, forwarders = [].freeze, local_zones = Pure::LocalZones::DEFAULT)
            tel_r << [:increment, :queries_received] if tel_r
            meta = {decision: "allow", cache: "miss", dnssec_state: nil, upstream: nil, rcode: 0}
            query = req.query
            q = query.questions.first

            if query.header.qd_count != 1 || q.nil?
              tel_r << [:increment, :queries_servfail] if tel_r
              response = Pure::Iterative.fail_response_for_query(query, :formerr)
              meta[:decision] = "refused"
              meta[:rcode] = response.header.rcode
              return [Pure::Wire.encode(response), meta]
            end

            decision = Pure::Policy.match(snapshot, q.qname)
            if decision != :allow
              tel_r << [:increment, :queries_blocked] if tel_r
              blocked = Pure::Iterative.block_response(query: query, decision: decision)
              meta[:decision] = decision.to_s
              meta[:rcode] = blocked.header.rcode
              return [Pure::Wire.encode(blocked), meta]
            end

            # RFC 6303 (ADR-060): same placement as the FiberEngine.
            if (local = Pure::LocalZones.answer(local_zones, query))
              meta[:cache] = "local"
              meta[:rcode] = local.header.rcode
              return [Pure::Wire.encode(local), meta]
            end

            dnssec_on = !trust_anchors.nil? && !trust_anchors.empty?
            # One deadline for the whole query, DNSSEC sub-resolutions included
            # (Phase 6 spec R-44).
            deadline = monotonic + (limits.total_resolve_timeout_ms / 1000.0)
            if dnssec_on && agg_cache && (synth = aggressive_consult(query, wl_cache, agg_cache, limits))
              meta[:cache] = "aggressive"
              meta[:dnssec_state] = "secure"
              meta[:rcode] = synth.header.rcode
              return [Pure::Wire.encode(synth), meta]
            end
            forwarding = !forwarders.empty?
            # With DNSSEC on, the leader of a miss caches only after validating
            # (Phase 6 spec B-5); finalize_dnssec settles :deferred_key.
            response, ext_meta = if forwarding
              run_forwarder(query, wl_cache, limits, cache_r, tel_r, forwarders, dnssec_on, defer_cache: dnssec_on)
            else
              run_state_machine(query, snapshot, wl_cache, limits, root_hints, cache_r, fl_r, tel_r, dnssec: dnssec_on, deadline: deadline, defer_cache: dnssec_on)
            end
            ext_meta = {} unless ext_meta.is_a?(Hash)
            begin
              if dnssec_on
                response, dnssec_state = finalize_dnssec(query, response, snapshot, wl_cache, limits, root_hints, cache_r, fl_r, tel_r, validators, trust_anchors, agg_cache, forwarders, deadline, ext_meta: ext_meta)
                meta[:dnssec_state] = dnssec_state.to_s if dnssec_state
              end
            ensure
              # A no-op once finalize_dnssec put the entry (the slot is gone).
              cache_r << [:iterate_failed, ext_meta[:deferred_key]] if ext_meta[:deferred_key] && cache_r
            end
            meta.merge!(ext_meta.except(:deferred_key, :hit_state))
            meta[:rcode] = response.header.rcode if response.respond_to?(:header)
            [Pure::Wire.encode(response), meta]
          rescue => e
            tel_r << [:event, :error, "iterator.unexpected_error", {error_class: e.class.name, message: e.message}] if tel_r
            response = Pure::Iterative.fail_response_for_query(req.query, :servfail)
            [Pure::Wire.encode(response), {decision: "refused", cache: "miss", dnssec_state: nil, upstream: nil, rcode: response.header.rcode}]
          end

          # @return [Array(Object, Hash)] (response Message or fail response,
          #   meta_extra Hash with :cache and :upstream)
          # DNSSEC 2nd pass (ADR-033) for the RactorEngine. Crypto is offloaded to
          # the Validator Pool for time isolation (design doc §9.3.6); DS/DNSKEY
          # fetches are internal DO=1 sub-resolutions on this Iterator.
          # @return [Array(Wire::Message, Symbol)] (response, dnssec_state)
          def self.finalize_dnssec(query, response, snapshot, wl_cache, limits, root_hints, cache_r, fl_r, tel_r, validators, trust_anchors, agg_cache = nil, forwarders = [].freeze, deadline = nil, ext_meta: {})
            deadline ||= monotonic + (limits.total_resolve_timeout_ms / 1000.0)
            rcode = response.header.rcode
            return [response, nil] unless rcode == Pure::Wire::RCODE[:noerror] || rcode == Pure::Wire::RCODE[:nxdomain]
            now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
            rr = 0
            verify = lambda do |canonical, rrsig, keys|
              if validators.empty?
                Pure::DNSSEC.validate_rrset(canonical, rrsig, keys, now, limits: limits)
              else
                v = validators[rr % validators.size]
                rr += 1
                v << [:validate_rrset, canonical, rrsig, keys, ::Ractor.current]
                receive_for(%i[secure bogus])
              end
            end
            # DNSSEC sub-resolutions (DS / DNSKEY) want an authoritative
            # answer at a specific (name, type) — QMin's intermediate NS
            # probes would derail them. The reference SyncDriver sets
            # qmin=false here; mirror that.
            forwarding = !forwarders.empty?
            resolve_message = lambda do |name, qtype|
              next :timeout if monotonic >= deadline # R-44
              sub = dnssec_subquery(name, qtype)
              # Never through a coalescing slot: this Iterator may hold the slot
              # for the same key until validation ends (Phase 6 B-5 follow-up).
              msg = if forwarding
                run_forwarder(sub, wl_cache, limits, cache_r, tel_r, forwarders, true, coalesce: false).first
              else
                run_state_machine(sub, snapshot, wl_cache, limits, root_hints, cache_r, fl_r, tel_r, dnssec: true, qname_minimization: false, deadline: deadline, coalesce: false).first
              end
              (monotonic >= deadline) ? :timeout : msg
            end
            dv = Carbuncle::Resolver::Shared::DnssecValidation
            hit_state = ext_meta[:hit_state]
            cd = query.header.cd == 1
            result =
              if !cd && (hit_state == :secure || hit_state == :insecure)
                dv.cached_result(hit_state, query) # stored already validated (B-5)
              else
                dv.validate(
                  response: response, client_query: query, trust_anchors: trust_anchors,
                  now: now, limits: limits, resolve_message: resolve_message, verify: verify
                )
              end
            store_validated(query, response, result, ext_meta, wl_cache, cache_r, limits, now)
            if agg_cache && result.dnssec_state == :secure && (rcode == Pure::Wire::RCODE[:nxdomain] || negative_noerror?(response))
              dv.aggressive_insert(agg_cache, response, monotonic, limits)
            end
            [dv.apply(response, query, result), result.dnssec_state]
          end

          # RFC 8198 local synthesis from validated NSEC/NSEC3 ranges. Skips when
          # the worker-local cache already has the answer (real cache precedence).
          def self.aggressive_consult(query, wl_cache, agg_cache, limits)
            q = query.questions.first
            return nil if q.nil?
            key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            return nil if wl_cache.get(key, now: monotonic)
            kind = agg_cache.synthesize(q.qname.downcase, q.qtype, q.qclass, monotonic, limits: limits)
            return nil unless kind
            soa = agg_cache.negative_soa(q.qname.downcase, monotonic)
            Carbuncle::Resolver::Shared::DnssecValidation.synthesize_negative(query, kind, soa)
          end

          def self.negative_noerror?(response)
            response.header.rcode == Pure::Wire::RCODE[:noerror] &&
              response.answers.none? { |rr| !rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
          end

          def self.dnssec_subquery(qname, qtype)
            header = Pure::Wire::Header.new(id: 0, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
              z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0)
            Pure::Wire::Message.new(header: header,
              questions: [Pure::Wire::Question.new(qname: qname, qtype: qtype, qclass: Pure::Wire::CLASS_IN)].freeze,
              answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil)
          end

          # Phase 6 spec B-5 / ADR-069 (see the FiberEngine's store_validated):
          # cache the validated verdict, write back an :indeterminate hit that
          # validated, never cache bogus or a timeout. No bad cache here.
          def self.store_validated(query, response, result, ext_meta, wl_cache, cache_r, limits, wall_now)
            q = query.questions.first
            state = result.dnssec_state
            verdict = state == :secure || state == :insecure
            cw = Carbuncle::Resolver::Shared::CacheWrite
            if (deferred = ext_meta[:deferred_key])
              entry =
                if query.header.cd == 1
                  cw.answer_entry(question: q, response: response, limits: limits, now: monotonic)
                elsif verdict
                  cw.answer_entry(question: q, response: response, limits: limits, now: monotonic, dnssec_state: state, wall_now: wall_now)
                end
              if entry
                wl_cache.put(deferred, entry)
                cache_r << [:put, deferred, entry]
              else
                cache_r << [:iterate_failed, deferred]
              end
            elsif ext_meta[:hit_state] == :indeterminate && query.header.cd == 0 && verdict
              key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
              entry = cw.answer_entry(question: q, response: response, limits: limits, now: monotonic, dnssec_state: state, wall_now: wall_now)
              if entry
                wl_cache.put(key, entry)
                cache_r << [:put, key, entry]
              end
            end
          end

          # @param coalesce [Boolean] false for DNSSEC fetches: read via :peek
          #   (no in-flight slot) and store with a non-broadcast :put
          def self.run_state_machine(query, snapshot, wl_cache, limits, root_hints, cache_r, fl_r, tel_r, dnssec: false, qname_minimization: true, deadline: nil, defer_cache: false, coalesce: true)
            state = Pure::Iterative.initial(
              query: query,
              limits: limits,
              root_hints: root_hints,
              qname_minimization: qname_minimization,
              dnssec: dnssec
            )
            deadline ||= monotonic + (limits.total_resolve_timeout_ms / 1000.0)
            acquired_addrs = []
            key = Pure::Cache::Key.new(name_lc: state.qname, qtype: state.qtype, qclass: state.qclass)
            succeeded = false
            cache_outcome = "miss"
            upstream_addr = nil
            hit_state = nil
            leader = false # owns the CacheRactor in-flight slot for `key`

            begin
              loop do
                if monotonic > deadline
                  tel_r << [:increment, :queries_servfail] if tel_r
                  return [Pure::Iterative.fail_response(state, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                end

                action = Pure::Iterative.next_action(state)
                case action.first
                when :cache_lookup
                  cache_key = action[1]
                  internal = action[2]
                  accept_glue = action[3]
                  now = monotonic
                  entry = wl_cache.get(cache_key, now: now)
                  entry = nil if entry&.glue? && !accept_glue # ADR-070
                  if entry
                    unless internal
                      tel_r << [:increment, :cache_hits] if tel_r
                      cache_outcome = "hit"
                      hit_state = entry.dnssec_state
                    end
                    state = Pure::Iterative.apply_cache_hit(state, entry, now)
                    next
                  end
                  if internal || !coalesce
                    # Internal sub-resolution (NS-address) lookup: read the central
                    # LRU via :peek (no coalescing in-flight registration, which the
                    # positive-only NS cache would never drain on failure). Not
                    # counted in client cache stats.
                    cache_r << [:peek, cache_key, ::Ractor.current]
                    reply = receive_for(%i[peek_hit peek_miss])
                    if reply.first == :peek_hit && !(reply[2].glue? && !accept_glue)
                      wl_cache.put(cache_key, reply[2])
                      cache_outcome = "hit" unless internal
                      state = Pure::Iterative.apply_cache_hit(state, reply[2], now)
                    else
                      state = Pure::Iterative.apply_cache_hit(state, nil, now)
                    end
                    next
                  end
                  emit_ractor_msg(tel_r, "iterator", "cache", "get")
                  cache_r << [:get, cache_key, ::Ractor.current]
                  # Phase 1 bug fix (discovered in Phase 1.5 conformance test):
                  # other ResolveRequest messages can interleave in the inbox
                  # while we wait for the cache reply. Ractor 4.0.4 has no
                  # receive_if, so we re-queue non-matching messages to the
                  # tail of our own inbox.
                  msg = receive_for(%i[cache_hit wait iterate])
                  emit_ractor_msg(tel_r, "cache", "iterator", "reply")
                  case msg.first
                  when :cache_hit
                    if msg[2].glue?
                      # Only glue under the client's name (ADR-070): resolve it.
                      # The CacheRactor registered no in-flight slot for a hit,
                      # so this run's :put simply stores the answer.
                      tel_r << [:increment, :cache_misses] if tel_r
                      cache_outcome = "miss"
                      state = Pure::Iterative.apply_cache_hit(state, nil, now)
                      next
                    end
                    tel_r << [:increment, :cache_hits] if tel_r
                    cache_outcome = "hit"
                    hit_state = msg[2].dnssec_state
                    wl_cache.put(cache_key, msg[2])
                    state = Pure::Iterative.apply_cache_hit(state, msg[2], now)
                  when :wait
                    drained = receive_for(%i[resolved iterate_failed])
                    if drained.first == :resolved
                      tel_r << [:increment, :cache_hits] if tel_r
                      cache_outcome = "coalesced"
                      hit_state = drained[2].dnssec_state
                      wl_cache.put(cache_key, drained[2])
                      state = Pure::Iterative.apply_cache_hit(state, drained[2], now)
                    else
                      tel_r << [:increment, :queries_servfail] if tel_r
                      return [Pure::Iterative.fail_response_for_query(query, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                    end
                  when :iterate
                    tel_r << [:increment, :cache_misses] if tel_r
                    cache_outcome = "miss"
                    leader = true
                    state = Pure::Iterative.apply_cache_hit(state, nil, now)
                  end
                when :delegation_lookup
                  cache_r << [:delegation_lookup, action[1], ::Ractor.current]
                  reply = receive_for(%i[delegation_result])
                  state = Pure::Iterative.apply_delegation(state, reply[2])
                when :cache_put
                  put_entry = build_ns_cache_entry(action[1], action[2], limits, monotonic)
                  if put_entry
                    wl_cache.put(action[1], put_entry)
                    # broadcast: false — delegation/NS puts are high-volume; a
                    # whole-wl_cache-flush per put floods iterator mailboxes.
                    cache_r << [:put, action[1], put_entry, false]
                  end
                  state = Pure::Iterative.apply_cache_put_done(state)
                when :now
                  state = Pure::Iterative.apply_clock(state, monotonic)
                when :random_bytes
                  state = Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(action[1]))
                when :query_ns
                  addr, packet = action[1], action[2]
                  transport = action[3] || :udp
                  addr_str = unwrap_addr(addr).first.to_s
                  upstream_addr = addr_str
                  fl_r << [:acquire, addr_str, ::Ractor.current] if fl_r
                  # Same self-resend filter as cache lookup.
                  receive_for([:granted]) if fl_r
                  acquired_addrs << addr_str
                  if tel_r
                    qn, qt = Pure::Iterative.outgoing_question(state)
                    tel_r << [:event, :debug, "iterator.upstream_query", {
                      ns_addr: addr_str,
                      qname_intermediate: qn,
                      qtype: qt,
                      depth: state.depth,
                      sidequery_budget_remaining: state.sidequery_budget,
                      transport: transport
                    }]
                  end
                  bytes = if transport == :tcp
                    tel_r << [:increment, :queries_tcp_fallback] if tel_r
                    tcp_send_recv(addr, packet, limits.upstream_timeout_ms)
                  else
                    udp_send_recv(addr, packet, limits.upstream_timeout_ms)
                  end
                  fl_r << [:release, addr_str] if fl_r
                  acquired_addrs.delete(addr_str)
                  state = Pure::Iterative.apply_response(state, bytes, addr)
                when :done
                  succeeded = true
                  # Only the leader of a miss owns the key; re-putting a hit
                  # would also forget its dnssec_state (Phase 6 B-5).
                  if cache_outcome == "miss"
                    return [action[1], {cache: cache_outcome, upstream: upstream_addr, deferred_key: key}] if defer_cache && leader
                    put_entry = build_cache_entry(query, action[1], limits, monotonic)
                    # Not the slot's owner: store without waking anyone's waiters
                    # through a worker-local flush broadcast.
                    cache_r << (leader ? [:put, key, put_entry] : [:put, key, put_entry, false]) if put_entry
                  end
                  return [action[1], {cache: cache_outcome, upstream: upstream_addr, hit_state: hit_state}]
                when :fail
                  tel_r << [:increment, :queries_servfail] if tel_r && action[1] == :servfail
                  return [Pure::Iterative.fail_response(state, action[1]), {cache: cache_outcome, upstream: upstream_addr}]
                else
                  return [Pure::Iterative.fail_response(state, :servfail), {cache: cache_outcome, upstream: upstream_addr}]
                end
              end
            ensure
              if fl_r
                acquired_addrs.each { |a|
                  begin
                    fl_r << [:release, a]
                  rescue
                    nil
                  end
                }
              end
              # Only the slot's owner may fail it.
              cache_r << [:iterate_failed, key] if leader && !succeeded && !cache_r.nil?
            end
          end

          # Phase 5 DoT (ADR-044) forwarding-mode resolution for the RactorEngine.
          # Coalesces on the client key via the CacheRactor (same :get/:put/
          # :iterate_failed protocol as run_state_machine), forwards on a miss over
          # the DoT transport (fresh connection per query in v1), relays + caches
          # the answer. Returns [response, {cache:, upstream:}].
          def self.run_forwarder(query, wl_cache, limits, cache_r, tel_r, forwarders, dnssec, defer_cache: false, coalesce: true)
            q = query.questions.first
            key = Pure::Cache::Key.new(name_lc: q.qname.downcase, qtype: q.qtype, qclass: q.qclass)
            now = monotonic
            unless coalesce
              # A DNSSEC fetch: no in-flight slot (see finalize_dnssec).
              cache_r << [:peek, key, ::Ractor.current]
              reply = receive_for(%i[peek_hit peek_miss])
              if reply.first == :peek_hit && !reply[2].glue?
                return [Pure::Forwarding.response_from_entry(query, reply[2], now), {cache: "hit", upstream: nil}]
              end
              fp = Carbuncle::Resolver::Shared::ForwarderPool.resolve(
                forwarders: forwarders, client_query: query, dnssec: dnssec,
                send_recv: ->(fwd, packet) { tls_send_recv(fwd, packet, limits.upstream_timeout_ms, tel_r) }
              )
              return [Pure::Iterative.fail_response_for_query(query, :servfail), {cache: "miss", upstream: nil}] if fp.nil?
              upstream_msg, fwd = fp
              relayed = Pure::Forwarding.relay_response(upstream_msg, query, max_ttl: limits.positive_max_ttl)
              entry = Carbuncle::Resolver::Shared::CacheWrite.answer_entry(question: q, response: relayed, limits: limits, now: monotonic)
              cache_r << [:put, key, entry, false] if entry
              return [relayed, {cache: "miss", upstream: fwd.address}]
            end

            cache_r << [:get, key, ::Ractor.current]
            msg = receive_for(%i[cache_hit wait iterate])
            case msg.first
            when :cache_hit
              tel_r << [:increment, :cache_hits] if tel_r
              wl_cache.put(key, msg[2])
              return [Pure::Forwarding.response_from_entry(query, msg[2], now), {cache: "hit", upstream: nil, hit_state: msg[2].dnssec_state}]
            when :wait
              drained = receive_for(%i[resolved iterate_failed])
              if drained.first == :resolved
                tel_r << [:increment, :cache_hits] if tel_r
                wl_cache.put(key, drained[2])
                return [Pure::Forwarding.response_from_entry(query, drained[2], monotonic), {cache: "coalesced", upstream: nil, hit_state: drained[2].dnssec_state}]
              end
              tel_r << [:increment, :queries_servfail] if tel_r
              return [Pure::Iterative.fail_response_for_query(query, :servfail), {cache: "miss", upstream: nil}]
            when :iterate
              tel_r << [:increment, :cache_misses] if tel_r
            end

            # leader: forward, then drain coalescing waiters via :put (cacheable)
            # or :iterate_failed (uncacheable / failure).
            drained = false
            begin
              fp = Carbuncle::Resolver::Shared::ForwarderPool.resolve(
                forwarders: forwarders, client_query: query, dnssec: dnssec,
                send_recv: ->(fwd, packet) { tls_send_recv(fwd, packet, limits.upstream_timeout_ms, tel_r) }
              )
              if fp.nil?
                tel_r << [:increment, :queries_servfail] if tel_r
                dot_all_failed_event(tel_r, forwarders)
                return [Pure::Iterative.fail_response_for_query(query, :servfail), {cache: "miss", upstream: nil}]
              end
              upstream_msg, fwd = fp
              tel_r << [:increment, :queries_forwarded] if tel_r
              relayed = Pure::Forwarding.relay_response(upstream_msg, query, max_ttl: limits.positive_max_ttl)
              if defer_cache
                drained = true # handed to finalize_dnssec via :deferred_key
                return [relayed, {cache: "miss", upstream: fwd.address, deferred_key: key}]
              end
              entry = Carbuncle::Resolver::Shared::CacheWrite.answer_entry(question: q, response: relayed, limits: limits, now: monotonic)
              if entry
                wl_cache.put(key, entry)
                cache_r << [:put, key, entry]
              else
                cache_r << [:iterate_failed, key]
              end
              drained = true
              [relayed, {cache: "miss", upstream: fwd.address}]
            ensure
              cache_r << [:iterate_failed, key] if !drained && !cache_r.nil?
            end
          end

          # Send `packet` to a DoT forwarder and return the framed response payload
          # (length prefix stripped), or nil on connect/TLS/timeout/short-read.
          # Fresh connection per query in v1 (per-Iterator-Ractor pooling is a
          # fast-follow). The SSLContext is built inside this Ractor. ADR-045.
          def self.tls_send_recv(forwarder, packet, timeout_ms, tel_r = nil)
            deadline = monotonic + (timeout_ms / 1000.0)
            ctx = Carbuncle::Resolver::Shared::Tls.build_client_context(
              profile: forwarder.profile, auth_name: forwarder.auth_name,
              spki_pins: forwarder.spki_pins, ca_file: forwarder.ca_file
            )
            sock = begin
              Socket.tcp(forwarder.address, forwarder.port, connect_timeout: timeout_ms / 1000.0)
            rescue => e
              dot_handshake_fail_event(tel_r, forwarder, "connect", e)
              return nil
            end
            ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
            ssl.sync_close = true
            ssl.hostname = forwarder.auth_name if forwarder.auth_name
            io = ssl.to_io
            begin
              ssl.connect_nonblock
            rescue IO::WaitReadable
              r = deadline - monotonic
              return dot_handshake_timeout(tel_r, forwarder, ssl) if r <= 0 || !IO.select([io], nil, nil, r)
              retry
            rescue IO::WaitWritable
              r = deadline - monotonic
              return dot_handshake_timeout(tel_r, forwarder, ssl) if r <= 0 || !IO.select(nil, [io], nil, r)
              retry
            rescue => e
              dot_handshake_fail_event(tel_r, forwarder, "handshake", e)
              return close_ssl_nil(ssl)
            end
            begin
              Carbuncle::Resolver::Shared::Tls.verify_peer!(ssl, profile: forwarder.profile, auth_name: forwarder.auth_name, spki_pins: forwarder.spki_pins)
            rescue => e
              dot_handshake_fail_event(tel_r, forwarder, "verify", e)
              return close_ssl_nil(ssl)
            end
            dot_handshake_ok_event(tel_r, forwarder, ssl)
            begin
              ssl.write([packet.bytesize].pack("n") + packet)
              len = tls_read_n(ssl, 2, deadline)
              if len.nil?
                dot_query_fail_event(tel_r, forwarder, nil)
                return nil
              end
              resp = tls_read_n(ssl, len.unpack1("n"), deadline)
              dot_query_fail_event(tel_r, forwarder, nil) if resp.nil?
              resp
            rescue => e
              dot_query_fail_event(tel_r, forwarder, e)
              nil
            ensure
              begin
                ssl&.close
              rescue
                nil
              end
            end
          end

          # Close the SSLSocket (sync_close closes the underlying TCP too) and
          # return nil, for the early-return handshake-failure paths.
          def self.close_ssl_nil(ssl)
            ssl&.close
          rescue
            nil
          end

          def self.dot_handshake_timeout(tel_r, forwarder, ssl)
            dot_handshake_fail_event(tel_r, forwarder, "handshake_timeout", nil)
            close_ssl_nil(ssl)
          end

          # Phase 5 DoT observability. The up-path transport otherwise swallows
          # every failure into a bare nil, so a dead / misconfigured upstream is
          # invisible in production. These ship a structured event to the
          # TelemetryRactor at the moment of failure; success is debug-only.
          def self.dot_observe(tel_r, key)
            tel_r << [:dot_observe, (Time.now.to_f * 1000).to_i, key] if tel_r
          end

          def self.dot_handshake_ok_event(tel_r, forwarder, ssl)
            dot_observe(tel_r, "iterator_handshake_ok")
            return unless tel_r
            tel_r << [:event, :debug, "iterator.dot_handshake_ok", {
              forwarder_addr: forwarder.address, port: forwarder.port,
              tls_version: ssl.ssl_version, cipher: ssl.cipher&.first, profile: forwarder.profile
            }]
          end

          def self.dot_handshake_fail_event(tel_r, forwarder, reason, error)
            dot_observe(tel_r, "iterator_handshake_fail")
            return unless tel_r
            payload = {forwarder_addr: forwarder.address, port: forwarder.port, profile: forwarder.profile, reason: reason}
            if error
              payload[:error_class] = error.class.name
              payload[:message] = error.message
            end
            tel_r << [:event, :warn, "iterator.dot_handshake_fail", payload]
          end

          def self.dot_query_fail_event(tel_r, forwarder, error)
            dot_observe(tel_r, "iterator_query_fail")
            return unless tel_r
            payload = {forwarder_addr: forwarder.address, port: forwarder.port, reason: error ? "exception" : "no_response"}
            payload[:error_class] = error.class.name if error
            tel_r << [:event, :warn, "iterator.dot_query_fail", payload]
          end

          # Every configured forwarder failed transport → SERVFAIL to the client.
          # qname is intentionally omitted (upstream-focused; no client PII).
          def self.dot_all_failed_event(tel_r, forwarders)
            dot_observe(tel_r, "iterator_all_failed")
            return unless tel_r
            tel_r << [:event, :warn, "iterator.dot_all_failed", {forwarders_tried: forwarders.size}]
          end

          def self.tls_read_n(ssl, n, deadline)
            buf = +""
            io = ssl.to_io
            while buf.bytesize < n
              chunk = ssl.read_nonblock(n - buf.bytesize, exception: false)
              case chunk
              when nil
                return nil
              when :wait_readable
                r = deadline - monotonic
                return nil if r <= 0 || !IO.select([io], nil, nil, r)
              when :wait_writable
                r = deadline - monotonic
                return nil if r <= 0 || !IO.select(nil, [io], nil, r)
              else
                buf << chunk
              end
            end
            buf
          end

          def self.monotonic
            Process.clock_gettime(Process::CLOCK_MONOTONIC)
          end

          # Block until a message whose first element matches one of
          # `allowed_firsts` is received. Other messages are re-queued
          # to the tail of the current Ractor's inbox so they will be
          # processed once we return to the main loop.
          def self.receive_for(allowed_firsts)
            loop do
              msg = ::Ractor.receive
              return msg if msg.is_a?(Array) && allowed_firsts.include?(msg.first)
              ::Ractor.current << msg
            end
          end

          # Phase 1.5 spec §6.4 / Q12: emit a ractor.msg telemetry event when
          # logging.level = debug. The Telemetry Ractor (Q19) drops it at info
          # level so production is not flooded.
          def self.emit_ractor_msg(tel_r, from, to, op)
            return unless tel_r
            tel_r << [:event, :debug, "ractor.msg", {
              from: from, to: to, op: op,
              t: Process.clock_gettime(Process::CLOCK_MONOTONIC)
            }]
          end

          def self.unwrap_addr(addr)
            if addr.respond_to?(:ip) && addr.respond_to?(:port)
              [addr.ip, addr.port]
            else
              [addr, 53]
            end
          end

          def self.udp_send_recv(addr, packet, timeout_ms)
            ip, port = unwrap_addr(addr)
            sock = UDPSocket.new(ip.ipv6? ? Socket::AF_INET6 : Socket::AF_INET)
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

          # TCP fallback for a truncated (TC=1) UDP response (RFC 7766). Resends the
          # identical query over TCP with the DNS-over-TCP 2-byte length framing and
          # returns the response payload (length prefix stripped), or nil on
          # connect/timeout/short-read so the state machine moves to the next NS.
          # Uses IO.select to bound the whole exchange to timeout_ms.
          def self.tcp_send_recv(addr, packet, timeout_ms)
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

          # Read exactly n bytes before the monotonic deadline using IO.select.
          # Returns nil on timeout/EOF.
          def self.tcp_read_n(sock, n, deadline)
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

          # Positive cache entry for a delegation NS RRset or NS address (A/AAAA)
          # from a :cache_put effect. Delegates to Shared::CacheWrite (ADR-031).
          def self.build_ns_cache_entry(key, rrs, limits, now)
            Carbuncle::Resolver::Shared::CacheWrite.ns_entry(key: key, rrs: rrs, limits: limits, now: now)
          end

          def self.build_cache_entry(query, response, limits, now)
            Carbuncle::Resolver::Shared::CacheWrite.answer_entry(
              question: query.questions.first, response: response, limits: limits, now: now
            )
          end
        end
      end
    end
  end
end
