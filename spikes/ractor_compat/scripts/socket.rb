# frozen_string_literal: true

# S4: UDPSocket + SO_REUSEPORT を 2 Ractor で同時 listen できるか
require "socket"

HOST = "127.0.0.1"
EPHEMERAL = 0

# Bind on parent to discover an available port number, then close — child
# Ractors will rebind with SO_REUSEPORT to the same port.
probe = UDPSocket.new
probe.bind(HOST, EPHEMERAL)
shared_port = probe.addr[1]
probe.close

def take(r)
  r.respond_to?(:value) ? r.value : r.take
end

ractors = [1, 2].map do |id|
  Ractor.new(id, shared_port, HOST) do |label, port, host|
    sock = UDPSocket.new
    sock.setsockopt(:SOCKET, :REUSEADDR, 1)
    reuseport_ok = begin
      sock.setsockopt(:SOCKET, :REUSEPORT, 1)
    rescue
      false
    end
    sock.bind(host, port)
    sock.close
    "ractor #{label} bound ok (REUSEPORT=#{reuseport_ok ? "yes" : "no/unsupported"})"
  end
end

ractors.each do |r|
  puts take(r)
rescue => e
  puts "[take] FAILED: #{e.class}: #{e.message}"
end
