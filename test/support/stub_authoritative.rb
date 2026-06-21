# frozen_string_literal: true

require "socket"

# Test-only authoritative server. Hosts an arbitrary set of zones — typical
# E2E setup uses 3 (root / TLD / leaf authoritative) — each on its own UDP+TCP
# ephemeral-port pair. Threads are started by #start and joined by #stop.
class StubAuthoritative
  W = Carbuncle::Resolver::Pure::Wire

  Zone = Data.define(:name, :records, :referrals, :soa)

  # @param truncate_udp [Boolean] when true, UDP responses are returned with the
  #   TC (truncation) bit set and empty sections, forcing the resolver to retry
  #   over TCP (RFC 7766). TCP responses are always complete. Used to exercise the
  #   upstream TCP-fallback path (ADR-042).
  def initialize(zones:, truncate_udp: false)
    @zones = zones
    @truncate_udp = truncate_udp
    @threads = []
    @udp_socks = {}
    @tcp_socks = {}
    @ports = {}
    @stop = false
    @query_count = 0
    @query_count_mutex = Mutex.new
  end

  attr_reader :ports

  # Total number of queries the stub has answered across all zones. Used by the
  # 3-way coalescing conformance test to confirm concurrent client queries
  # collapse to a bounded number of upstream queries (Phase 3 spec §7).
  def query_count
    @query_count_mutex.synchronize { @query_count }
  end

  def start
    @zones.each do |zone|
      udp = UDPSocket.new
      udp.bind("127.0.0.1", 0)
      udp_port = udp.addr[1]
      tcp = TCPServer.new("127.0.0.1", 0)
      tcp_port = tcp.addr[1]
      @udp_socks[zone.name] = udp
      @tcp_socks[zone.name] = tcp
      @ports[zone.name] = {udp: udp_port, tcp: tcp_port}

      @threads << Thread.new { run_udp(zone, udp) }
      @threads << Thread.new { run_tcp(zone, tcp) }
    end
    self
  end

  def stop
    @stop = true
    @udp_socks.each_value { |s|
      begin
        s.close
      rescue
        nil
      end
    }
    @tcp_socks.each_value { |s|
      begin
        s.close
      rescue
        nil
      end
    }
    @threads.each { |t|
      begin
        t.kill
      rescue
        nil
      end
    }
    @threads.each { |t|
      begin
        t.join(0.1)
      rescue
        nil
      end
    }
  end

  private

  def run_udp(zone, sock)
    until @stop
      ready, = IO.select([sock], nil, nil, 0.2)
      next unless ready
      begin
        packet, from = sock.recvfrom(4096)
        response = build_response(zone, packet, truncate: @truncate_udp)
        sock.send(response, 0, from[3], from[1]) if response
      rescue IOError, Errno::EBADF
        break
      rescue => e
        warn "[stub udp #{zone.name}] #{e.class}: #{e.message}"
      end
    end
  end

  def run_tcp(zone, server)
    until @stop
      ready, = IO.select([server], nil, nil, 0.2)
      next unless ready
      begin
        conn = server.accept
        len_bytes = conn.read(2)
        next if len_bytes.nil? || len_bytes.bytesize < 2
        length = len_bytes.unpack1("n")
        packet = conn.read(length)
        next if packet.nil?
        response = build_response(zone, packet)
        if response
          conn.write([response.bytesize].pack("n") + response)
        end
        conn.close
      rescue IOError, Errno::EBADF
        break
      rescue => e
        warn "[stub tcp #{zone.name}] #{e.class}: #{e.message}"
      end
    end
  end

  def build_response(zone, packet, truncate: false)
    query = W.decode(packet)
    q = query.questions.first
    qname_lc = q.qname.downcase
    @query_count_mutex.synchronize { @query_count += 1 }

    # Truncated UDP response: TC=1 with empty sections forces a TCP retry.
    if truncate
      header = W::Header.new(
        id: query.header.id, qr: 1, opcode: 0, aa: 0, tc: 1, rd: query.header.rd, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: W::RCODE[:noerror],
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
      )
      return W.encode(W::Message.new(
        header: header, questions: [q].freeze,
        answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
      ))
    end

    answers = []
    authority = []
    additional = []
    rcode = W::RCODE[:noerror]
    aa = 0

    # Find referrals first (most specific)
    referral_key = zone.referrals.keys.sort_by { |k| -k.length }.find do |zk|
      qname_lc == zk || qname_lc.end_with?(".#{zk}")
    end

    if referral_key
      info = zone.referrals[referral_key]
      info[:ns].each do |ns_name|
        authority << W::RR::NS.new(name: referral_key, ttl: 3600, nsdname: ns_name)
      end
      info[:glue].each do |glue|
        additional << W::RR::A.new(name: glue[:name], ttl: 3600, addr: IPAddr.new(glue[:addr]).freeze)
      end
      # referral has aa=0 (not authoritative for the delegated zone)
    else
      aa = 1
      matching = zone.records.select { |rr| rr.name.downcase == qname_lc && rr_type_matches?(rr, q.qtype) }
      if !matching.empty?
        answers.concat(matching)
      elsif owned_name?(zone, qname_lc)
        # Authoritative but no record of this type → NODATA (NOERROR + SOA)
        authority << zone.soa if zone.soa
      else
        # Authoritative for this zone but name doesn't exist
        rcode = W::RCODE[:nxdomain]
        authority << zone.soa if zone.soa
      end
    end

    header = W::Header.new(
      id: query.header.id, qr: 1, opcode: 0, aa: aa, tc: 0, rd: query.header.rd, ra: 0,
      z: 0, ad: 0, cd: 0, rcode: rcode,
      qd_count: 1, an_count: answers.length,
      ns_count: authority.length, ar_count: additional.length
    )
    response = W::Message.new(
      header: header,
      questions: [q].freeze, answers: answers.freeze,
      authority: authority.freeze, additional: additional.freeze, edns: nil
    )
    W.encode(response)
  rescue W::DecodeError
    nil
  end

  def rr_type_matches?(rr, qtype)
    rr_type = case rr
    when W::RR::A then W::TYPE[:A]
    when W::RR::AAAA then W::TYPE[:AAAA]
    when W::RR::CNAME then W::TYPE[:CNAME]
    when W::RR::NS then W::TYPE[:NS]
    when W::RR::SOA then W::TYPE[:SOA]
    when W::RR::MX then W::TYPE[:MX]
    when W::RR::TXT then W::TYPE[:TXT]
    when W::RR::SRV then W::TYPE[:SRV]
    when W::RR::PTR then W::TYPE[:PTR]
    else 0
    end
    # CNAME always matches (resolver chases it)
    return true if rr.is_a?(W::RR::CNAME)
    rr_type == qtype
  end

  def owned_name?(zone, qname_lc)
    zone.records.any? { |rr| rr.name.downcase == qname_lc }
  end
end
