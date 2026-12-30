# frozen_string_literal: true

# Readiness check for tests that boot a UDP listener on a known port.
#
# Connecting a UDPSocket is no such check: it only records the peer address, so
# it succeeds with nobody listening, and a query sent before the listener binds
# is lost. This reads the kernel's socket table instead (Linux only). Sending a
# probe datagram would add events to the ones under test, and trying to bind the
# port could make the listener's own bind fail.
module UdpPortProbe
  def port_open_udp?(port)
    suffix = ":%04X" % port
    File.foreach("/proc/net/udp").any? { |line| line.split[1].end_with?(suffix) }
  end
end
