# frozen_string_literal: true

require "socket"

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 1 spec §6.3 — 1 socket 1 Ractor 直列 Listener.
        #
        # Supports UDP and TCP via `transport:` parameter. SO_REUSEPORT is
        # enabled so multiple Listener Ractors can bind the same (addr, port)
        # for throughput. Each Listener owns one client-IP TokenBucket LRU
        # (Q3, Listener-local rate limit) and a round-robin pointer over the
        # Iterator pool (Q17).
        #
        # Stop semantics (Q18 / P1-S2 fallback): the engine closes the socket
        # before sending `:stop`; the Listener's `IO.select` blocks for up to
        # 100ms, then on socket-close the recv path raises IOError which the
        # outer `begin/rescue` converts into a clean exit.
        module Listener
          def self.spawn(id:, transport:, host:, port:, iterators:, telemetry:, rate_limit_qps:, rate_limit_burst:, bucket_capacity: 10_000)
            ::Ractor.new(
              id, transport, host, port, iterators, telemetry,
              rate_limit_qps, rate_limit_burst, bucket_capacity,
              name: "listener-#{transport}-#{id}"
            ) do |my_id, t, addr, p, iters, tel, qps, burst, bucket_cap|
              begin
                sock = Carbuncle::Resolver::Engines::Ractor::Listener.build_socket(t, addr, p)
              rescue => e
                warn "[listener-#{t}-#{my_id}] startup FAILED: #{e.class}: #{e.message}"
                raise
              end
              # Simple insertion-order LRU keyed by client_addr String.
              buckets = {}
              rr_counter = 0
              corr_counter = 0

              loop do
                # IO.select with a short timeout so that socket close (from
                # Engine#stop) breaks us out via IOError on the next iteration.
                begin
                  ready, = IO.select([sock], nil, nil, 0.5)
                rescue IOError
                  break
                end
                next unless ready

                begin
                  if t == :udp
                    packet, from = sock.recvfrom(65535)
                    client_addr = from[3]
                  else
                    conn, peer = sock.accept_nonblock(exception: false)
                    if conn == :wait_readable || conn.nil?
                      next
                    end
                    client_addr = peer.ip_address
                    len_bytes = conn.read(2)
                    next if len_bytes.nil? || len_bytes.bytesize < 2
                    plen = len_bytes.unpack1("n")
                    if plen > 65535
                      begin
                        conn.close
                      rescue
                        nil
                      end
                      next
                    end
                    packet = conn.read(plen)
                    next if packet.nil?
                  end
                rescue IOError, Errno::EBADF
                  break
                rescue => e
                  warn "[listener-#{t}-#{my_id}] recv error: #{e.class}: #{e.message}"
                  next
                end

                # Rate limit (Q3): client_addr → TokenBucket simple LRU
                now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                bucket = buckets.delete(client_addr) || Carbuncle::Resolver::Engines::Ractor::TokenBucket.new(qps: qps, burst: burst, now: now)
                allowed = bucket.consume(now)
                buckets[client_addr] = bucket
                buckets.shift while buckets.size > bucket_cap
                unless allowed
                  tel << [:increment, :queries_rate_limited] if tel
                  refused_bytes = Carbuncle::Resolver::Engines::Ractor::Listener.build_refused(packet)
                  Carbuncle::Resolver::Engines::Ractor::Listener.send_back(t, sock, conn, from, refused_bytes) if refused_bytes
                  next
                end

                # Decode the query, fail-fast on malformed packets.
                begin
                  query = Carbuncle::Resolver::Pure::Wire.decode(packet)
                rescue Carbuncle::Resolver::Pure::Wire::DecodeError
                  next
                end

                corr_counter += 1
                correlation_id = "#{my_id}-#{corr_counter}"
                rr_counter += 1
                iterator = iters[rr_counter % iters.size]
                iterator << Carbuncle::Resolver::Engines::Ractor::Messages::ResolveRequest.new(
                  query: query,
                  listener_id: my_id.to_s,
                  correlation_id: correlation_id
                )

                # Wait for ResolveReply (Q2: serial).
                reply = ::Ractor.receive
                if reply.respond_to?(:response_bytes)
                  Carbuncle::Resolver::Engines::Ractor::Listener.send_back(t, sock, conn, from, reply.response_bytes)
                end
              ensure
                if t == :tcp
                  begin
                    conn&.close
                  rescue
                    nil
                  end
                end
              end

              begin
                sock.close
              rescue
                nil
              end
            end
          end

          # Helpers exposed to the Ractor block via the enclosing module.
          # Because Ractor blocks cannot capture `self`, the block calls
          # `Carbuncle::Resolver::Engines::Ractor::Listener.build_socket` etc.

          def self.build_socket(transport, host, port)
            s = if transport == :udp
              UDPSocket.new(addr_family(host))
            else
              ::Socket.new(addr_family(host), :STREAM, 0)
            end
            s.setsockopt(:SOCKET, :REUSEADDR, 1)
            begin
              s.setsockopt(:SOCKET, :REUSEPORT, 1)
            rescue
              # Not available on this OS; ignore.
            end
            if transport == :udp
              s.bind(host, port)
            else
              s.bind(::Socket.pack_sockaddr_in(port, host))
              s.listen(64)
            end
            s
          end

          def self.addr_family(host)
            host.include?(":") ? ::Socket::AF_INET6 : ::Socket::AF_INET
          end

          def self.send_back(transport, sock, conn, from, bytes)
            if transport == :udp
              sock.send(bytes, 0, from[3], from[1])
            else
              conn.write([bytes.bytesize].pack("n") + bytes)
            end
          end

          def self.build_refused(packet)
            decoded = Carbuncle::Resolver::Pure::Wire.decode(packet)
            response = Carbuncle::Resolver::Pure::Iterative.fail_response_for_query(decoded, :refused)
            Carbuncle::Resolver::Pure::Wire.encode(response)
          rescue
            nil
          end
        end
      end
    end
  end
end
