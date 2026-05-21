# frozen_string_literal: true

# S5: Pure::Wire::Message ツリーが Ractor.make_shareable を通せるか
$LOAD_PATH.unshift File.expand_path("../../../lib", __dir__)
require "carbuncle"

W = Carbuncle::Resolver::Pure::Wire

q = W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
a = W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)
hdr = W::Header.new(
  id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 1,
  z: 0, ad: 0, cd: 0, rcode: 0,
  qd_count: 1, an_count: 1, ns_count: 0, ar_count: 0
)
msg = W::Message.new(
  header: hdr, questions: [q].freeze, answers: [a].freeze,
  authority: [].freeze, additional: [].freeze, edns: nil
)

begin
  shareable = Ractor.make_shareable(msg)
  puts "[parent] shareable=#{Ractor.shareable?(shareable)}"
rescue => e
  puts "[parent] make_shareable FAILED: #{e.class}: #{e.message}"
  exit 1
end

begin
  r = Ractor.new(shareable) do |incoming|
    [incoming.header.id, incoming.questions.first.qname, incoming.answers.first.addr.to_s]
  end
  val = r.respond_to?(:value) ? r.value : r.take
  puts "[ractor] sent across: #{val.inspect}"
rescue => e
  puts "[ractor] send across FAILED: #{e.class}: #{e.message}"
end
