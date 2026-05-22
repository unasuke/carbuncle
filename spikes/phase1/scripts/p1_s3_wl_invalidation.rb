# frozen_string_literal: true

# P1-S3: Phase 1.5 spec §6.5 / Q5 — Worker-local cache invalidation overhead 計測
#
# 使い方:
#   bundle exec ruby spikes/phase1/scripts/p1_s3_wl_invalidation.rb
#
# QPS をだんだん上げながら新規 qname を投入し、各 Iterator の WL cache が
# 中央 CacheRactor からの :wl_cache_flush で何度クリアされるかを観察する。
#
# 観測ターゲット: telemetry の cache_hits / cache_misses 比率の推移と、
# Engine#stats から得られる cache_size。
require_relative "../../../lib/carbuncle"
$LOAD_PATH.unshift File.expand_path("../../../test/support", __dir__)
require "stub_authoritative"
require "socket"
require "stringio"

W = Carbuncle::Resolver::Pure::Wire
P = Carbuncle::Resolver::Pure::Policy
I = Carbuncle::Resolver::Pure::Iterative
S = Carbuncle::Resolver::Shared
R = Carbuncle::Resolver::Reference
E = Carbuncle::Resolver::Engines::Ractor

UNIQUE_QNAMES = ENV.fetch("UNIQUE_QNAMES", "200").to_i
TOTAL_QUERIES = ENV.fetch("TOTAL_QUERIES", "2000").to_i

# Stub authoritative with 200 unique A records
records = UNIQUE_QNAMES.times.map do |i|
  W::RR::A.new(name: "q#{i}.example.com.", ttl: 60, addr: IPAddr.new("203.0.113.#{i % 256}").freeze)
end
soa = W::RR::SOA.new(
  name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
  serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
)
stub = StubAuthoritative.new(zones: [
  StubAuthoritative::Zone.new(
    name: "example.com.", records: records, soa: soa, referrals: {}
  )
])
stub.start

probe = UDPSocket.new
probe.bind("127.0.0.1", 0)
port = probe.addr[1]
probe.close

config = Carbuncle::Resolver::Shared::Config.new(
  {},
  listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
  limits: S::LIMITS_V0,
  initial_snapshot: P.build,
  root_hints: [I::NSCandidate.new(
    name: "a.root-servers.test.",
    addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, stub.ports["example.com."][:udp]),
    ttl: 3600, zone_cut: "."
  )].freeze,
  iterator_count: 4,
  workers_per_listener: 4,
  worker_local_size: 1000,
  cache_max_entries: 1000,
  refresh_interval: 0,
  log_level: :error,
  control_socket: "/tmp/p1_s3_control.sock",
  engine: "ractor"
)

engine = E::Engine.new(config)
engine_thread = Thread.new { engine.start }
20.times {
  sleep 0.05
  break if UDPSocket.new.tap { |s|
             s.connect("127.0.0.1", port)
             s.close
           }
  true
}
sleep 0.3

# Phase 1: warm up — fetch each unique qname once
puts "## Warming WL cache with #{UNIQUE_QNAMES} unique qnames"
UNIQUE_QNAMES.times do |i|
  sock = UDPSocket.new
  msg = W::Message.new(
    header: W::Header.new(
      id: i & 0xFFFF, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
      z: 0, ad: 0, cd: 0, rcode: 0,
      qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
    ),
    questions: [W::Question.new(qname: "q#{i}.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
    answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
  )
  sock.send(W.encode(msg), 0, "127.0.0.1", port)
  ready, = IO.select([sock], nil, nil, 2)
  sock.recvfrom(4096) if ready
  sock.close
end

stats_warm = engine.stats
puts "  after warmup: cache_hits=#{stats_warm[:cache_hits]} cache_misses=#{stats_warm[:cache_misses]}"

# Phase 2: replay random queries from the warmed set (should be all cache hits modulo WL flushes)
puts
puts "## Replay #{TOTAL_QUERIES} random queries (should be all cache_hit)"
start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
TOTAL_QUERIES.times do |i|
  qname_idx = rand(UNIQUE_QNAMES)
  sock = UDPSocket.new
  msg = W::Message.new(
    header: W::Header.new(
      id: (i + UNIQUE_QNAMES) & 0xFFFF, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
      z: 0, ad: 0, cd: 0, rcode: 0,
      qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
    ),
    questions: [W::Question.new(qname: "q#{qname_idx}.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
    answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
  )
  sock.send(W.encode(msg), 0, "127.0.0.1", port)
  ready, = IO.select([sock], nil, nil, 2)
  sock.recvfrom(4096) if ready
  sock.close
end
elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start

stats_final = engine.stats
hits_delta = (stats_final[:cache_hits] || 0) - (stats_warm[:cache_hits] || 0)
misses_delta = (stats_final[:cache_misses] || 0) - (stats_warm[:cache_misses] || 0)

puts "  elapsed=#{elapsed.round(2)}s, qps=#{(TOTAL_QUERIES / elapsed).round(0)}"
puts "  cache_hits +#{hits_delta}, cache_misses +#{misses_delta}"
puts "  hit ratio = #{(hits_delta.to_f / (hits_delta + misses_delta) * 100).round(1)}%"

engine.stop
begin
  engine_thread.join(3)
rescue
  nil
end
stub.stop
