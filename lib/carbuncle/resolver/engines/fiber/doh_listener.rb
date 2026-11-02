# frozen_string_literal: true

require "uri"

module Carbuncle
  module Resolver
    module Engines
      module Fiber
        # Phase 5 DoH (RFC 8484, ADR-055). Serves DNS queries over HTTPS.
        #
        # Everything HTTP is async-http's: framing, HPACK, flow control, stream
        # state. What lives here is the translation to and from a DNS wire
        # message and the same rate limit / telemetry trailer every other
        # listener uses (`ListenerSupport`). The protocol rules themselves are
        # in `Pure::Doh` so they can be tested without a socket.
        #
        # Unlike `Listener`, this one does not own a bound socket: async-http
        # binds inside `#run` via the endpoint. The accept loop is still ours,
        # which is what makes doh_max_connections enforceable (ADR-057).
        class DohListener
          include ListenerSupport

          W = Carbuncle::Resolver::Pure::Wire
          Doh = Carbuncle::Resolver::Pure::Doh

          # classify's symbols -> HTTP status. The pure layer stays free of HTTP.
          STATUS = {
            bad_request: 400,
            not_found: 404,
            method_not_allowed: 405,
            payload_too_large: 413,
            unsupported_media_type: 415
          }.freeze

          # Set per connection in the accept loop, read in the request handler.
          # Fiber storage is inherited by the per-stream fibers async-http spawns
          # for HTTP/2, which is what makes this work at all.
          CLIENT_ADDR_KEY = :carbuncle_doh_client_addr

          # How often #run checks Engine#stopped? (same as Listener).
          POLL_INTERVAL = 0.5

          def initialize(engine:, id:, host:, port:, path:, tls:, bucket_capacity: 10_000)
            @engine = engine
            @id = id
            @host = host
            @port = port
            @path = path
            @tls = tls
            @bucket_capacity = bucket_capacity
            @buckets = {}
            @conns = 0
          end

          # @param task [Async::Task] unused; async-http manages its own tasks,
          #   but the signature matches Listener#run so the engine treats both
          #   listeners the same way.
          def run(_task = nil)
            # Required here rather than from lib/carbuncle.rb: a resolver with no
            # listen.doh never loads the HTTP stack (ADR-055).
            require "async/http/server"
            require "async/http/endpoint"

            endpoint = Async::HTTP::Endpoint.parse(
              "https://#{authority}",
              ssl_context: @engine.doh_server_context(@tls)
            )
            server = Async::HTTP::Server.for(endpoint) { |request| dispatch(request) }
            # Driving accept ourselves (instead of server.run) is what gives us
            # the per-connection hook: the cap, the client address and the
            # handshake counter all live here.
            #
            # Phase 6 spec C-2 (R-27): the accept loop runs in a child task so
            # this one can watch #stopped? like every other listener. Stopping
            # the child unwinds the endpoint's bind block, which closes the
            # socket, and stops the connection tasks under it.
            accept_task = Async::Task.current.async do
              endpoint.accept { |peer, address| serve(server, peer, address) }
            end
            sleep POLL_INTERVAL until @engine.stopped?
          ensure
            accept_task&.stop
          end

          private

          # IPv6 literals need brackets in an authority.
          def authority
            @host.include?(":") ? "[#{@host}]:#{@port}" : "#{@host}:#{@port}"
          end

          def serve(server, peer, address)
            client_addr = peer_ip(address)
            # By the time async-http hands us the peer the TLS handshake has
            # already succeeded — it happens inside the endpoint wrapper, which
            # is also why a failed one is invisible to us (ADR-057).
            if @conns >= @engine.limits.doh_max_connections
              conn_refused_event(client_addr)
              close_quietly(peer)
              return
            end
            @conns += 1
            handshake_ok_event(client_addr, peer)
            ::Fiber[CLIENT_ADDR_KEY] = client_addr
            begin
              server.accept(peer, address)
            ensure
              @conns -= 1
            end
          end

          def dispatch(request)
            handle_request(request)
          rescue => e
            # One failed request must not take the connection (and its other
            # streams) down with it. No qname, URL or body in the payload.
            @engine.log(:error, "listener.doh_internal_error",
              error_class: e.class.name, message: e.message)
            empty_response(500)
          end

          def handle_request(request)
            recv_at = monotonic
            client_addr = ::Fiber[CLIENT_ADDR_KEY]
            target = request.path.to_s
            path, _, query_string = target.partition("?")
            verb = request.method.to_s.upcase
            pairs = (verb == "POST") ? [] : parse_query(query_string)
            return empty_response(400) if pairs.nil?

            # Stage 1 covers everything that does not need the body. The
            # placeholder body_size of 1 cannot trip the size or empty-body
            # rules; POST decides those below, once the body has actually been
            # read (§6.2 — a wrong path must never cause a read).
            verdict = Doh.classify(
              method: verb, path: path, expected_path: @path,
              content_type: request.headers["content-type"],
              body_size: 1, query_pairs: pairs,
              max_body_bytes: max_body_bytes
            )
            return error_response(verdict) unless verdict == :ok

            if verb == "POST"
              packet, failure = read_body(request)
              return error_response(failure) if failure
            else
              packet = Doh.decode_dns_param(pairs[0][1])
            end

            query = decode(packet)
            return empty_response(400) if query.nil?

            refused = nil
            unless rate_ok?(client_addr, packet) { |bytes| refused = bytes }
              # Rate limiting is a DNS-level refusal, not an HTTP failure: a 4xx
              # makes clients treat the resolver as broken (§6.4).
              return refused ? dns_response(refused, "no-store") : empty_response(400)
            end

            bytes, meta = @engine.iterator.handle(query)
            after_send(query, meta, client_addr, recv_at, :doh)
            dns_response(bytes, cache_control(bytes, meta))
          end

          # §6.11: prefer the declared length so an oversized body is refused
          # without reading it; fall back to a bounded read when the length is
          # unknown (HTTP/2, chunked).
          # @return [Array(String, nil), Array(nil, Symbol)]
          def read_body(request)
            body = request.body
            return [nil, :bad_request] if body.nil?
            max = max_body_bytes
            declared = body.length
            return [nil, :payload_too_large] if declared && declared > max

            buf = +"".b
            while (chunk = body.read)
              buf << chunk
              return [nil, :payload_too_large] if buf.bytesize > max
            end
            return [nil, :bad_request] if buf.empty?
            [buf, nil]
          end

          # [[name, value], ...] in order, duplicates preserved — classify needs
          # both. nil when the query string is not decodable at all.
          def parse_query(query_string)
            return [] if query_string.nil? || query_string.empty?
            URI.decode_www_form(query_string)
          rescue ArgumentError
            nil
          end

          # §6.9. The decision-level no-store cases cannot be derived from TTLs:
          # a null-blocked answer carries a perfectly ordinary TTL.
          def cache_control(response_bytes, meta)
            return "no-store" if meta[:decision].to_s.start_with?("block")
            rcode = meta[:rcode]
            return "no-store" if rcode == W::RCODE[:servfail] || rcode == W::RCODE[:refused]
            response = begin
              W.decode(response_bytes)
            rescue
              nil
            end
            return "no-store" if response.nil?
            age = Doh.max_age(response)
            age.zero? ? "no-store" : "max-age=#{age}"
          end

          def dns_response(bytes, cache_control)
            ::Protocol::HTTP::Response[200, {
              "content-type" => Doh::MEDIA_TYPE,
              "cache-control" => cache_control
            }, [bytes]]
          end

          def error_response(verdict)
            status = STATUS.fetch(verdict, 400)
            return ::Protocol::HTTP::Response[405, {"allow" => "GET, POST"}, []] if status == 405
            empty_response(status)
          end

          def empty_response(status)
            ::Protocol::HTTP::Response[status, {}, []]
          end

          def max_body_bytes
            @engine.limits.doh_max_body_bytes
          end

          def peer_ip(address)
            address.ip_address
          rescue
            nil
          end

          def close_quietly(peer)
            peer.close
          rescue
            nil
          end

          def handshake_ok_event(client_addr, peer)
            @engine.observe_doh("listener_handshake_ok")
            ssl = peer.respond_to?(:ssl_version) ? peer : nil
            @engine.log(:debug, "listener.doh_handshake_ok",
              client_addr: client_addr,
              tls_version: ssl&.ssl_version,
              cipher: ssl&.cipher&.first)
          end

          def conn_refused_event(client_addr)
            @engine.incr(:doh_conns_refused)
            @engine.observe_doh("listener_conn_refused")
            @engine.log(:warn, "listener.doh_conn_refused",
              client_addr: client_addr, limit: @engine.limits.doh_max_connections)
          end
        end
      end
    end
  end
end
