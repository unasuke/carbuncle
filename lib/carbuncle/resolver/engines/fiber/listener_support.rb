# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 5 DoH (ADR-055). The parts of a FiberEngine listener that have
        # nothing to do with how bytes arrive: rate limiting, wire decode, and
        # the log + telemetry trailer emitted once a response has gone out.
        #
        # `Listener` (UDP / TCP / DoT) and `DohListener` share these. What stays
        # behind in each is the transport itself — accept loops, framing,
        # connection caps, TLS handshake — because those have nothing in common
        # once HTTP is in the picture.
        #
        # Includers must provide: `@engine`, `@id`, `@buckets` (Hash) and
        # `@bucket_capacity`.
        module ListenerSupport
          W = Carbuncle::Resolver::Pure::Wire
          TW = Carbuncle::Resolver::Shared::TelemetryWriter

          # Reply shape TelemetryWriter.build_query_row expects.
          Reply = Data.define(:decision, :upstream, :cache, :dnssec_state, :rcode)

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
            # over the encrypted transport, not the subset that gets persisted
            # (ADR-051 / ADR-058).
            case transport
            when :dot then @engine.observe_dot("listener_queries")
            when :doh then @engine.observe_doh("listener_queries")
            end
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
            if qlog == :blocked_only && TW.skip_for_blocked_only?(row)
              # Not in queries_*, but still one of the hour's queries (F-1).
              @engine.telemetry.observe_skipped(row)
            else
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
