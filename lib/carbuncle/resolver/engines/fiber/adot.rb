# frozen_string_literal: true

require "ipaddr"
require "async"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # RFC 9539 opportunistic DoT to authoritative servers, bolted onto the
        # FiberEngine's :query_ns handling (ADoT spec §4.2 / §6). The pure state
        # machine still asks for a query over :udp or :tcp; this decides whether
        # that query goes over DoT, over Do53 with a probe queued, or over Do53
        # only, and falls back to Do53 within the same call so the state machine
        # only ever sees nil when Do53 failed too.
        class Adot
          A = Carbuncle::Resolver::Pure::Adot

          DEFAULT_PORT_FOR = ->(addr) { addr.is_a?(IPAddr) ? 853 : nil }
          SAVE_INTERVAL_SEC = 300

          HANDSHAKE_FAILURES = %i[connect_refused connect_timeout handshake handshake_timeout verify].freeze

          # Placeholder in @running while a probe task is spawned. Task#async
          # runs the block until its first yield, so a probe that finishes
          # without yielding runs its ensure before the spawn returns.
          STARTING = :starting

          attr_reader :pool

          # @param port_for [#call] addr -> DoT port, or nil to leave addr on Do53
          # @param clock [#call] -> Integer epoch ms
          def initialize(engine:, limits:, state_path:, port_for: DEFAULT_PORT_FOR, clock: nil)
            @engine = engine
            @limits = limits
            @port_for = port_for
            @clock = clock || -> { (Time.now.to_f * 1000).to_i }
            @params = A::Params.new(persistence_ms: limits.adot_persistence_ms, damping_ms: limits.adot_damping_ms)
            @pool = DotPool.new(max_conns_per_key: limits.adot_max_conns_per_server, idle_timeout_ms: limits.adot_idle_timeout_ms)
            @store = state_path ? AdotStateStore.new(path: state_path, max_servers: limits.adot_max_servers, log: method(:log)) : nil
            @table = {}          # ip => Pure::Adot::Record, least recently used first
            @ports = {}          # ip => DoT port the pool knows it by (dropped with the table entry)
            @queue = []          # waiting probes: [ip, port, packet]
            @pending = {}        # ip => true while a probe is queued or running
            @running = {}        # ip => Async::Task, or STARTING while it is being spawned
            @probes_dropped = 0
            @sessions_exhausted = 0
            @dirty = false
            @stopping = false
            @task = nil
          end

          # Load the state file and start the periodic save. Call inside the
          # engine's reactor.
          def start(task)
            @task = task
            if @store
              @store.load.each { |ip, record| @table[ip] = record }
            else
              log(:info, "iterator.adot_state_ephemeral")
            end
            task.async { save_loop } if @store
          end

          # Stop probes without recording their outcome, then save and close
          # (ADoT spec §6.3.1). Called once the reactor has wound down.
          def shutdown
            cancel_probes
            save if @store
            @pool.close_all
          end

          # @param do53 [#call] transport -> bytes | nil (the existing UDP/TCP path)
          # @return [String, nil]
          def send_recv(addr, packet, transport, &do53)
            port = @port_for.call(addr)
            return cleartext(transport, &do53) if port.nil?
            ip = addr.to_s
            @ports[ip] = port
            record = touch(ip)
            case A.decide(record, now: @clock.call, params: @params, established: @pool.established?(ip, port))
            when :encrypted_only
              foreground(ip, port, packet, record, transport, &do53)
            when :do53_and_probe
              enqueue_probe(ip, port, packet)
              cleartext(transport, &do53)
            else
              cleartext(transport, &do53)
            end
          end

          # Control plane view (ADoT spec §6.6).
          def stats
            counts = @table.each_value.map(&:status).tally
            {
              adot_servers_success: counts[:success] || 0,
              adot_servers_fail: counts[:fail] || 0,
              adot_servers_timeout: counts[:timeout] || 0,
              adot_sessions_open: @pool.open,
              adot_probes_queued: @queue.size,
              adot_probes_dropped: @probes_dropped,
              adot_sessions_exhausted: @sessions_exhausted
            }
          end

          # For tests and the state file.
          def record_for(ip)
            @table[ip]
          end

          private

          def foreground(ip, port, packet, record, transport, &do53)
            result = begin
              @pool.query(forwarder(ip, port), packet,
                handshake_timeout_ms: @limits.adot_connect_timeout_ms,
                query_timeout_ms: @limits.upstream_timeout_ms,
                may_open: method(:session_available?),
                validate: ->(bytes) { A.response_matches?(packet, bytes) })
            ensure
              # This query may have freed a session a requeued probe is
              # waiting for.
              dispatch unless @queue.empty?
            end
            count_wire(result)
            now = @clock.call
            if result.kind == :no_capacity
              @sessions_exhausted += 1
              return cleartext(transport, &do53)
            end
            # C-4: the server's connections stayed busy past upstream_timeout_ms.
            # Congestion, not a DoT failure: send this one over Do53.
            return cleartext(transport, &do53) if result.kind == :pool_timeout
            if result.ok?
              store(ip, A.response_received(record_after_handshake(record, result, now), now: now))
              return result.bytes
            end
            reason = result.kind
            # RFC 9539 §4.6.6: the session is gone. Drop the other idle
            # connection too, or `established?` keeps the failed server on
            # DoT-only and every query pays a DoT round trip before falling back.
            @pool.close_idle(ip, port)
            store(ip, failed(record_after_handshake(record, result, now), reason, now))
            observe("fallback")
            log(:info, "iterator.adot_query_fail", ns_addr: ip, reason: reason.to_s)
            cleartext(transport, &do53)
          end

          def enqueue_probe(ip, port, packet)
            return if @stopping || @pending[ip]
            if @queue.size >= @limits.adot_probe_queue_max
              @probes_dropped += 1
              return
            end
            @pending[ip] = true
            @queue << [ip, port, packet]
            dispatch
          end

          # Start queued probes while there are free slots. The slot is taken
          # before the task is spawned: a probe that completes without yielding
          # (re-check says no, or :no_capacity) frees it in its ensure, and the
          # finished task must not be written back over that. At most the
          # current queue length is taken per call, because a :no_capacity probe
          # puts itself back at the end and would otherwise be picked up again.
          def dispatch
            return if @stopping || @task.nil?
            @queue.size.times do
              break if @running.size >= @limits.adot_max_concurrent_probes
              job = @queue.shift or break
              ip = job[0]
              @running[ip] = STARTING
              task = @task.async { run_probe(*job) }
              @running[ip] = task if @running[ip] == STARTING
            end
          end

          def run_probe(ip, port, packet)
            requeued = false
            record = @table[ip] || A::EMPTY
            now = @clock.call
            # Re-check: a foreground connection may have succeeded, or a
            # failure been recorded, while this waited in the queue.
            return unless A.decide(record, now: now, params: @params, established: @pool.established?(ip, port)) == :do53_and_probe
            # `initiated` is recorded only once a connection really starts: a
            # probe turned away for lack of a session has not tried the server
            # and must not leave it looking tried (it would then be damped).
            may_open = lambda do
              next false unless session_available?
              store(ip, A.initiated(@table[ip] || record, now: @clock.call))
              true
            end
            result = @pool.query(forwarder(ip, port), packet,
              handshake_timeout_ms: @limits.adot_probe_timeout_ms,
              query_timeout_ms: @limits.upstream_timeout_ms,
              may_open: may_open,
              validate: ->(bytes) { A.response_matches?(packet, bytes) })
            return if @stopping
            count_wire(result)
            if result.kind == :no_capacity || result.kind == :pool_timeout
              # Wait for a session (or a pool slot, C-4) to free up: the end of
              # a foreground query or of another probe dispatches it again.
              @queue << [ip, port, packet]
              requeued = true
              return
            end
            record = @table[ip] || record
            now = @clock.call
            if result.ok?
              was_success = record.status == :success
              store(ip, A.response_received(A.handshake_ok(record, now: now), now: now))
              unless was_success
                observe("probe_ok")
                log(:info, "iterator.adot_probe_ok", ns_addr: ip, handshake_ms: result.handshake_ms, tls_version: result.tls_version)
              end
            else
              reason = result.kind
              @pool.close_idle(ip, port)
              store(ip, failed(record_after_handshake(record, result, now), reason, now))
              log(:debug, "iterator.adot_probe_fail", ns_addr: ip, reason: reason.to_s)
            end
          ensure
            @running.delete(ip)
            @pending.delete(ip) unless requeued
            dispatch unless requeued
          end

          # The state transition for a failure (ADoT spec §6.2.1).
          def failed(record, reason, now)
            case reason
            when :connect_timeout, :handshake_timeout then A.timed_out(record, now: now)
            when :connect_refused, :handshake, :verify then A.handshake_failed(record, now: now)
            else A.transport_failed(record, now: now)
            end
          end

          def record_after_handshake(record, result, now)
            result.new_connection ? A.handshake_ok(record, now: now) : record
          end

          # may_open for the pool: make room under adot_max_sessions by closing
          # the longest-idle connection, or refuse when every one is busy.
          def session_available?
            return true if @pool.open < @limits.adot_max_sessions
            evicted = @pool.evict_oldest_idle
            return false if evicted.nil?
            log(:debug, "iterator.adot_session_evicted", ns_addr: evicted[0], idle_ms: evicted[2])
            true
          end

          def cleartext(transport, &do53)
            observe("sent_cleartext")
            do53.call(transport)
          end

          def count_wire(result)
            result.writes.times { observe("sent_encrypted") }
            observe("handshake_ok") if result.new_connection
            observe("handshake_fail") if HANDSHAKE_FAILURES.include?(result.kind)
          end

          def cancel_probes
            @stopping = true
            @queue.clear
            @running.each_value { |t| t.stop unless t == STARTING }
            @running.clear
            @pending.clear
          end

          # Look up and mark as most recently used.
          def touch(ip)
            record = @table.delete(ip)
            @table[ip] = record || A::EMPTY
          end

          def store(ip, record)
            return if @stopping
            @table.delete(ip)
            @table[ip] = record
            evict(@table.first[0]) while @table.size > @limits.adot_max_servers
            @dirty = true
          end

          # Forget a server entirely: its state and what the pool keeps for it.
          # Otherwise the pool's semaphores and idle lists would grow with every
          # address a referral ever named, past adot_max_servers.
          def evict(ip)
            @table.delete(ip)
            port = @ports.delete(ip)
            @pool.forget(ip, port) if port
          end

          def save
            return unless @dirty
            @dirty = false if @store.save(@table.to_a)
          end

          def save_loop
            elapsed = 0
            until @engine.stopped?
              sleep 1
              elapsed += 1
              next if elapsed < SAVE_INTERVAL_SEC
              elapsed = 0
              save
            end
            cancel_probes
          end

          def forwarder(ip, port)
            Carbuncle::Resolver::Shared::Config::Forwarder.new(address: ip, port: port, auth_name: nil, spki_pins: [].freeze, profile: :opportunistic, ca_file: nil)
          end

          def observe(key)
            @engine.observe_adot(key)
          end

          def log(level, name, **payload)
            @engine.log(level, name, **payload)
          end
        end
      end
    end
  end
end
