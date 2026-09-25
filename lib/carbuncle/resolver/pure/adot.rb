# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      # RFC 9539 unilateral opportunistic DoT to authoritative servers (ADoT
      # spec §4.1). Holds the per-server fields RFC 9539 Table 2 keeps across
      # restarts, and decides how a query to that server is sent. No IO: the
      # engine owns sessions, the probe queue and every deadline, and passes
      # the current wall-clock time in.
      #
      # Times are Unix epoch milliseconds so a Record written to the state
      # file still means something after a restart. A clock that steps back
      # makes `now - t` negative, which reads as "still within the window" —
      # the safe direction (stay on DoT / keep damping).
      module Adot
        STATUSES = %i[success fail timeout].freeze

        # status: nil | :success | :fail | :timeout
        Record = Data.define(:status, :initiated, :completed, :last_response)
        EMPTY = Record.new(status: nil, initiated: nil, completed: nil, last_response: nil)
        Params = Data.define(:persistence_ms, :damping_ms)

        module_function

        # How the engine sends a query to this server:
        #   :encrypted_only — DoT only (RFC 9539 §4.6.1)
        #   :do53_and_probe — Do53, and queue a probe (§4.6.3)
        #   :do53_only      — Do53 only
        # `established` is whether a DoT connection to the server exists (idle
        # or in use). Whether a probe is already running or queued is the
        # engine's to check.
        def decide(record, now:, params:, established:)
          return :encrypted_only if established
          return :encrypted_only if fresh_success?(record, now, params)
          may_initiate?(record, now, params) ? :do53_and_probe : :do53_only
        end

        # §4.6.3: a connection attempt starts.
        def initiated(record, now:)
          record.with(initiated: now)
        end

        # §4.6.4: the handshake completed.
        def handshake_ok(record, now:)
          record.with(status: :success, completed: now, last_response: now)
        end

        # §4.6.5: the handshake failed.
        def handshake_failed(record, now:)
          record.with(status: :fail, completed: now)
        end

        # §4.6.3: the attempt ran past its deadline (the engine's clock).
        def timed_out(record, now:)
          record.with(status: :timeout, completed: now)
        end

        # §4.6.6: an established transport failed. `completed` moves too so
        # damping counts from this failure, not from the original handshake.
        def transport_failed(record, now:)
          record.with(status: :fail, completed: now)
        end

        # §4.6.9: a response arrived over DoT.
        def response_received(record, now:)
          record.with(last_response: now)
        end

        # Whether `response_bytes` is a well-formed response to `query_packet`:
        # it decodes, QR=1, the TxID matches, and the question matches exactly
        # (qname byte-for-byte, so 0x20 case randomization is checked, plus
        # qtype and qclass).
        def response_matches?(query_packet, response_bytes)
          return false if response_bytes.nil? || response_bytes.empty?
          query = Wire.decode(query_packet)
          response = Wire.decode(response_bytes)
          return false unless response.header.qr == 1 && response.header.id == query.header.id
          q = query.questions.first
          r = response.questions.first
          !q.nil? && !r.nil? && r.qname == q.qname && r.qtype == q.qtype && r.qclass == q.qclass
        rescue Wire::DecodeError
          false
        end

        # §4.6.1, second clause.
        def fresh_success?(record, now, params)
          record.status == :success && !record.last_response.nil? &&
            now - record.last_response < params.persistence_ms
        end

        # §4.6.3. The last clause is ours: an attempt that started but never
        # recorded an outcome (e.g. a probe cut short at shutdown) would, read
        # literally, never be retried; retry it once damping has passed.
        def may_initiate?(record, now, params)
          case record.status
          when :success
            true
          when :fail, :timeout
            record.completed.nil? || now - record.completed > params.damping_ms
          else
            record.initiated.nil? || now - record.initiated > params.damping_ms
          end
        end
        private_class_method :fresh_success?, :may_initiate?
      end
    end
  end
end
