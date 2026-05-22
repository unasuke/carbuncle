# frozen_string_literal: true

# P1-S1: Phase 1.5 spec §6.4 / Q12 / Q19 — Ractor messaging overhead 計測
#
# 使い方:
#   bundle exec ruby spikes/phase1/scripts/p1_s1_ractor_msg_overhead.rb
#
# 1 query を RactorEngine に流し、各 Ractor 間 send/recv 境界で発火する
# `ractor.msg` event を JSON ログから抽出して per-query timestamp 列を出す。
#
# Phase 1.5 spec §6.4 で確定した P1-S1 計測手法 (Q12):
# - 各 Ractor (Listener / Iterator / CacheRactor / FetchLimiter) が
#   send/recv 境界に `telemetry << [:event, :debug, "ractor.msg", ...]` を
#   発火する (Phase 1.5 中に Engine 側へ追加)
# - logging.level = debug 設定時のみ emit (Q19)
# - 本スクリプトが temporary engine を立ち上げて 1000 query を投げ、stdout
#   から ractor.msg event を parse して latency 集計
#
# 注: ractor.msg event の emit 実装自体は Phase 1.5 PR で Iterator /
# Listener / CacheRactor / FetchLimiter に追加する。本スクリプトはその event
# が出てくる前提で動作する。

require_relative "../../../lib/carbuncle"
require "json"
require "socket"
require "stringio"
require "securerandom"

W = Carbuncle::Resolver::Pure::Wire
P = Carbuncle::Resolver::Pure::Policy
I = Carbuncle::Resolver::Pure::Iterative
S = Carbuncle::Resolver::Shared
E = Carbuncle::Resolver::Engines::Ractor

QUERY_COUNT = ENV.fetch("QUERY_COUNT", "1000").to_i

# Capture stdout via tempfile so we can parse JSON log events after the run.
log_path = "/tmp/p1_s1_ractor_msg_#{Process.pid}.log"
log_io = File.open(log_path, "w")
$stdout.reopen(log_io)
$stdout.sync = true

# Engine setup with logging.level = debug (Q19 gate)
snapshot = P.build(block_exact: ["nope.example.com"])
listen_port = begin
  s = UDPSocket.new
  s.bind("127.0.0.1", 0)
  port = s.addr[1]
  s.close
  port
end

config = Carbuncle::Resolver::Shared::Config.new(
  {},
  listen_specs: [{transport: :udp, host: "127.0.0.1", port: listen_port}].freeze,
  limits: S::LIMITS_V0,
  initial_snapshot: snapshot,
  root_hints: [I::NSCandidate.new(
    name: "a.root-servers.test.",
    addr: IPAddr.new("127.0.0.1").freeze,
    ttl: 3600, zone_cut: "."
  )].freeze,
  iterator_count: 4,
  workers_per_listener: 4,
  worker_local_size: 100,
  cache_max_entries: 100,
  refresh_interval: 0,
  log_level: :debug,
  control_socket: "/tmp/p1_s1_control.sock",
  engine: "ractor"
)

engine = E::Engine.new(config)
engine_thread = Thread.new { engine.start }

# Wait for listener ready
20.times {
  break if UDPSocket.new.tap { |s| s.connect("127.0.0.1", listen_port) }.close && true
  sleep 0.05
}
sleep 0.2

# Send QUERY_COUNT queries (block decision so we don't need an upstream)
QUERY_COUNT.times do |i|
  msg = W::Message.new(
    header: W::Header.new(
      id: i & 0xFFFF, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
      z: 0, ad: 0, cd: 0, rcode: 0,
      qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
    ),
    questions: [W::Question.new(qname: "nope.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
    answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
  )
  packet = W.encode(msg)
  sock = UDPSocket.new
  sock.send(packet, 0, "127.0.0.1", listen_port)
  ready, = IO.select([sock], nil, nil, 2)
  sock.recvfrom(4096) if ready
  sock.close
end

engine.stop
engine_thread.join(3)
log_io.close

# Parse stdout for ractor.msg events
events = []
File.foreach(log_path) do |line|
  data = begin
    JSON.parse(line)
  rescue
    nil
  end
  next unless data && data["event"] == "ractor.msg"
  events << data["payload"]
end

if events.empty?
  warn "no ractor.msg events captured. Did P1-S1 emit points get added to Listener/Iterator/Cache/FetchLimiter?"
  exit 1
end

# Group by correlation_id, calculate per-query span
by_corr = events.group_by { |e| e["correlation_id"] }
spans = by_corr.values.map do |evs|
  evs.sort_by { |e| e["t"] }
end

# Summary stats
ractor_hops = spans.map(&:length)
spans_sec = spans.map { |s| s.last["t"].to_f - s.first["t"].to_f }
puts({
  query_count: QUERY_COUNT,
  events_total: events.length,
  avg_hops_per_query: (ractor_hops.sum.to_f / ractor_hops.length).round(2),
  avg_span_sec: (spans_sec.sum.to_f / spans_sec.length).round(6),
  p50_span_sec: spans_sec.sort[spans_sec.length / 2].round(6),
  p99_span_sec: spans_sec.sort[(spans_sec.length * 0.99).to_i].round(6)
}.to_json)
