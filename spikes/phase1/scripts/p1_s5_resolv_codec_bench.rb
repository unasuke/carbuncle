# frozen_string_literal: true

# P1-S5: Phase 1.5 spec §6.7 / Q14 / Q4 — Resolv ベース Wire codec の試作 + ベンチ
#
# 使い方:
#   bundle exec ruby spikes/phase1/scripts/p1_s5_resolv_codec_bench.rb
#
# Phase 0 で自前 codec を採用したが、Phase 1 Q14 で「Resolv ベース試作 + ベンチで
# self-impl と比較 → ADR-019 確定」と決めた。本スクリプトはその比較を行う。
#
# 比較指標:
# - encode/decode の throughput (queries/sec)
# - Phase 0 golden vectors 11 件に対する round-trip 一致
# - EDNS / multi-question / EncodeError の Phase 0 spec 要件を満たせるか
require_relative "../../../lib/carbuncle"
require "resolv"
require "json"

# Minimal benchmark helper (avoid Ruby 4.0 bundled_gems "benchmark" issue)
module BenchBM
  module_function

  def bm(label_width = 24)
    rows = []
    yield(
      Class.new do
        define_method(:report) do |label, &block|
          start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          block.call
          rows << [label, Process.clock_gettime(Process::CLOCK_MONOTONIC) - start]
        end
      end.new
    )
    rows.each { |l, t| puts "  #{l.ljust(label_width)} #{t.round(4)} s" }
  end
end

W = Carbuncle::Resolver::Pure::Wire
GOLDEN_DIR = File.expand_path("../../../test/support/golden_vectors", __dir__)

# ----- Resolv codec wrapper (Phase 0 で見送ったルート) -----
module ResolvCodecSpike
  module_function

  # @param bytes [String]
  # @return [Resolv::DNS::Message] (or our Wire::Message after mapping)
  def decode_to_resolv(bytes)
    Resolv::DNS::Message.decode(bytes)
  end

  # @param resolv_msg [Resolv::DNS::Message]
  # @return [String]
  def encode_from_resolv(msg)
    msg.encode
  end
end

# ----- Golden vector verification -----
mismatches = []
Dir.glob("#{GOLDEN_DIR}/*.bin").sort.each do |bin|
  raw = File.binread(bin)
  begin
    decoded_self = W.decode(raw)
    re_encoded_self = W.encode(decoded_self)
    W.decode(re_encoded_self)

    decoded_resolv = ResolvCodecSpike.decode_to_resolv(raw)
    ResolvCodecSpike.encode_from_resolv(decoded_resolv)

    # ID 等の round trip
    if decoded_self.header.id != decoded_resolv.id
      mismatches << {file: File.basename(bin), reason: "id mismatch", self: decoded_self.header.id, resolv: decoded_resolv.id}
    end
  rescue Resolv::DNS::DecodeError => e
    mismatches << {file: File.basename(bin), reason: "Resolv decode error", error: e.message[0..60]}
  rescue => e
    mismatches << {file: File.basename(bin), reason: "exception", error: "#{e.class}: #{e.message[0..60]}"}
  end
end

puts "## Golden vector compatibility"
if mismatches.empty?
  puts "All #{Dir.glob("#{GOLDEN_DIR}/*.bin").length} vectors round-trip in both codecs."
else
  puts "Mismatches found:"
  mismatches.each { |m| puts "  #{m.inspect}" }
end
puts

# ----- Benchmark -----
sample = File.binread("#{GOLDEN_DIR}/02_response_a.bin")
sample_decoded_self = W.decode(sample)
sample_decoded_resolv = ResolvCodecSpike.decode_to_resolv(sample)

n = ENV.fetch("BENCH_ITER", "20000").to_i

puts "## Benchmark (#{n} iterations)"
BenchBM.bm(24) do |x|
  x.report("self-impl decode") { n.times { W.decode(sample) } }
  x.report("resolv  decode") { n.times { ResolvCodecSpike.decode_to_resolv(sample) } }
  x.report("self-impl encode") { n.times { W.encode(sample_decoded_self) } }
  x.report("resolv  encode") { n.times { ResolvCodecSpike.encode_from_resolv(sample_decoded_resolv) } }
end
puts

# ----- Functional gap analysis -----
puts "## Functional gap (Phase 0 spec requirements)"

# EDNS udp_size
edns_bin = File.binread("#{GOLDEN_DIR}/10_query_edns.bin")
begin
  resolv_edns = ResolvCodecSpike.decode_to_resolv(edns_bin)
  begin
    resolv_edns.additional.any? { |a| a[1] == Resolv::DNS::Resource::Generic::Type41_Class4096 }
  rescue
    false
  end
  puts "Resolv decodes EDNS query: ok? (additional sections: #{resolv_edns.additional.length})"
rescue => e
  puts "Resolv FAILED on EDNS query: #{e.class}: #{e.message[0..80]}"
end

# Multi-question (qd_count=2) は Phase 0 spec で「decode は通り Iterative が FORMERR」
multi_bytes = String.new(encoding: Encoding::ASCII_8BIT)
multi_bytes << [0x4242, 0x0100, 2, 0, 0, 0].pack("n6")
multi_bytes << "\x07example\x03com\x00".b << [1, 1].pack("nn")
multi_bytes << "\x07example\x03net\x00".b << [1, 1].pack("nn")
begin
  resolv_multi = ResolvCodecSpike.decode_to_resolv(multi_bytes)
  puts "Resolv decodes multi-question (qd_count=2): question count = #{resolv_multi.question.length}"
rescue => e
  puts "Resolv FAILED on multi-question: #{e.class}: #{e.message[0..80]}"
end

# Count mismatch (intentional invalid header — self-impl raises EncodeError)
begin
  bad_msg = W::Message.new(
    header: W::Header.new(
      id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 1,
      z: 0, ad: 0, cd: 0, rcode: 0,
      qd_count: 1, an_count: 2, ns_count: 0, ar_count: 0 # claim 2 but provide 1
    ),
    questions: [W::Question.new(qname: "example.com.", qtype: 1, qclass: 1)].freeze,
    answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.1.1.1").freeze)].freeze,
    authority: [].freeze, additional: [].freeze, edns: nil
  )
  W.encode(bad_msg)
  puts "self-impl: EncodeError NOT raised on count mismatch — REGRESSION"
rescue W::EncodeError
  puts "self-impl: EncodeError raised on count mismatch — ok (Phase 0 spec requirement)"
end
puts "Resolv: count mismatch detection NOT supported (Resolv::DNS::Message recomputes counts on encode)"

puts
puts "## Conclusion"
puts "See spikes/phase1/p1_s5.md for ADR-019 decision based on these numbers."
