# frozen_string_literal: true

require "socket"
require "openssl"
require "tls_fixtures"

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
  # @param dot [Symbol, nil] ADoT spec §7.2. nil (default): no DoT listener.
  #   Otherwise each zone also listens for DoT on its own port (ports[zone][:dot])
  #   with a self-signed certificate, in one of these modes (switchable at
  #   runtime with #dot_mode=):
  #     :serve          — answer, many queries per connection
  #     :bad_txid       — answer with the TxID changed
  #     :handshake_only — complete the handshake, read queries, never answer
  #     :reset          — complete the handshake, drop the connection on the
  #                       first query
  #     :stall          — accept TCP, never answer the ClientHello
  # @param host [String] loopback address to bind. ADoT keeps its state per IP,
  #   so tests that need several distinct servers use 127.0.0.2, 127.0.0.3, ...
  def initialize(zones:, truncate_udp: false, dot: nil, host: "127.0.0.1")
    @host = host
    @zones = zones
    @truncate_udp = truncate_udp
    @dot_mode = dot
    @threads = []
    @udp_socks = {}
    @tcp_socks = {}
    @dot_socks = {}
    @ports = {}
    @stop = false
    @query_count = 0
    @query_count_mutex = Mutex.new
    @counts = Hash.new(0)   # :udp / :tcp / :dot queries, :dot_connections
    @dot_servernames = []   # SNI of every accepted DoT connection (nil when absent)
    @dot_live = []
  end

  attr_reader :ports, :host
  attr_accessor :dot_mode

  # Queries received over :udp / :tcp / :dot, or :dot_connections accepted.
  def count(kind)
    @query_count_mutex.synchronize { @counts[kind] }
  end

  def dot_servernames
    @query_count_mutex.synchronize { @dot_servernames.dup }
  end

  # Close every open DoT connection, as a server does to idle clients.
  def close_idle_dot_connections
    live = @query_count_mutex.synchronize { @dot_live.dup.tap { @dot_live.clear } }
    live.each do |ssl|
      ssl.close
    rescue
      nil
    end
  end

  # Stop listening for DoT so new connections are refused.
  def close_dot
    @dot_socks.each_value do |s|
      s.close
    rescue
      nil
    end
  end

  # Total number of queries the stub has answered across all zones. Used by the
  # 3-way coalescing conformance test to confirm concurrent client queries
  # collapse to a bounded number of upstream queries (Phase 3 spec §7).
  def query_count
    @query_count_mutex.synchronize { @query_count }
  end

  def start
    @zones.each do |zone|
      udp = UDPSocket.new
      udp.bind(@host, 0)
      udp_port = udp.addr[1]
      tcp = TCPServer.new(@host, 0)
      tcp_port = tcp.addr[1]
      @udp_socks[zone.name] = udp
      @tcp_socks[zone.name] = tcp
      @ports[zone.name] = {udp: udp_port, tcp: tcp_port}

      @threads << Thread.new { run_udp(zone, udp) }
      @threads << Thread.new { run_tcp(zone, tcp) }
      start_dot(zone) if @dot_mode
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
    close_dot
    close_idle_dot_connections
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

  def start_dot(zone)
    fixture = TlsFixtures.self_signed(auth_name: "stub-auth.test")
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert = fixture[:cert]
    ctx.key = fixture[:key]
    ctx.alpn_select_cb = ->(protocols) { protocols.include?("dot") ? "dot" : nil }
    # Record the SNI on the socket itself; returning nil keeps this context.
    ctx.servername_cb = lambda do |(ssl, name)|
      ssl.instance_variable_set(:@stub_sni, name)
      nil
    end
    server = TCPServer.new(@host, 0)
    @dot_socks[zone.name] = server
    @ports[zone.name][:dot] = server.addr[1]
    @threads << Thread.new do
      until @stop
        begin
          ready, = IO.select([server], nil, nil, 0.2)
          next unless ready
          conn = server.accept
        rescue IOError, Errno::EBADF
          break
        end
        @query_count_mutex.synchronize { @counts[:dot_connections] += 1 }
        @threads << Thread.new(conn) { |c| serve_dot(zone, c, ctx) }
      end
    end
  end

  def serve_dot(zone, conn, ctx)
    if @dot_mode == :stall
      sleep 0.1 until @stop || conn.closed?
      return
    end
    ssl = OpenSSL::SSL::SSLSocket.new(conn, ctx)
    ssl.sync_close = true
    ssl.accept
    @query_count_mutex.synchronize do
      @dot_servernames << ssl.instance_variable_get(:@stub_sni)
      @dot_live << ssl
    end
    loop do
      len = ssl.read(2)
      break if len.nil? || len.bytesize < 2
      packet = ssl.read(len.unpack1("n"))
      break if packet.nil?
      @query_count_mutex.synchronize { @counts[:dot] += 1 }
      case @dot_mode
      when :handshake_only then next
      when :reset then break
      end
      response = build_response(zone, packet)
      break if response.nil?
      if @dot_mode == :bad_txid
        response = response.dup
        response.setbyte(0, response.getbyte(0) ^ 0xff)
      end
      ssl.write([response.bytesize].pack("n") + response)
    end
  rescue
    nil
  ensure
    begin
      (ssl || conn).close
    rescue
      nil
    end
  end

  def run_udp(zone, sock)
    until @stop
      ready, = IO.select([sock], nil, nil, 0.2)
      next unless ready
      begin
        packet, from = sock.recvfrom(4096)
        @query_count_mutex.synchronize { @counts[:udp] += 1 }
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
        @query_count_mutex.synchronize { @counts[:tcp] += 1 }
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

    # A DS query at a delegation point lives in the parent zone (RFC 4035 §2.4)
    # — so when records contain a DS for the queried name, answer authoritatively
    # before the referral branch fires. Otherwise referrals win as usual.
    direct = zone.records.select { |rr| rr.name.downcase == qname_lc && rr_type_matches?(rr, q.qtype) }
    # A DS query for the cut itself is the parent's to answer even when no DS
    # exists — that NODATA (with its NSEC) is how an unsigned delegation is
    # proven (Phase 6 spec B-4). Only below the cut does the referral apply.
    ds_at_cut = q.qtype == W::TYPE[:DS] && qname_lc == referral_key && owned_name?(zone, qname_lc)
    if referral_key && !ds_at_cut && (q.qtype != W::TYPE[:DS] || direct.empty?)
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
      if !direct.empty?
        answers.concat(direct)
        # Auto-attach covering RRSIGs so DNSSEC-aware tests don't have to
        # hand-curate them in every assertion. RRSIGs covering CNAME ride along
        # too when the answer is a CNAME chain.
        answers.concat(covering_rrsigs(zone.records, qname_lc, direct))
      elsif owned_name?(zone, qname_lc)
        # Authoritative but no record of this type → NODATA (NOERROR + SOA)
        authority << zone.soa if zone.soa
        authority.concat(denial_proof(zone.records, qname_lc))
      else
        # Authoritative for this zone but name doesn't exist
        rcode = W::RCODE[:nxdomain]
        authority << zone.soa if zone.soa
        authority.concat(denial_proof(zone.records, qname_lc))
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

  # CNAME always matches (resolver chases it); otherwise delegate the type
  # mapping to Wire.rr_type — the single source of truth that also knows
  # DnssecRR types so the stub can answer DNSKEY/DS/RRSIG/NSEC queries from
  # signed test zones (ADR-043). RRSIG is auxiliary — it's never the "matching"
  # answer; cover_rrsigs / denial_proof attach them as side records.
  def rr_type_matches?(rr, qtype)
    return false if rr.is_a?(W::DnssecRR::RRSIG)
    return true if rr.is_a?(W::RR::CNAME)
    W.rr_type(rr) == qtype
  end

  # Pick RRSIGs from `records` that cover the types of the matched answer RRs at
  # the same owner. For a CNAME, also pick the RRSIG covering CNAME so the chain
  # can follow it securely.
  def covering_rrsigs(records, qname_lc, answers)
    covered_types = answers.map { |rr| W.rr_type(rr) }.uniq
    records.select do |rr|
      rr.is_a?(W::DnssecRR::RRSIG) &&
        rr.name.downcase == qname_lc &&
        covered_types.include?(rr.type_covered)
    end
  end

  # NSEC / NSEC3 proof records (and their RRSIGs) used in NXDOMAIN / NODATA
  # authorities. Real authoritative servers compute these per-query; here we just
  # forward every NSEC/NSEC3 + matching RRSIG present in the zone, which is
  # enough for tests to feed denial_rrsets to the validator.
  def denial_proof(records, _qname_lc)
    nsec = records.select { |rr| rr.is_a?(W::DnssecRR::NSEC) || rr.is_a?(W::DnssecRR::NSEC3) }
    return [] if nsec.empty?
    covered = nsec.map { |rr| W.rr_type(rr) }
    nsec + records.select do |rr|
      rr.is_a?(W::DnssecRR::RRSIG) &&
        (covered.include?(rr.type_covered) || rr.type_covered == W::TYPE[:SOA])
    end
  end

  def owned_name?(zone, qname_lc)
    zone.records.any? { |rr| rr.name.downcase == qname_lc }
  end
end
