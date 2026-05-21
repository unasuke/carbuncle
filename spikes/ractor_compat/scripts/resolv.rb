# frozen_string_literal: true

# S1: Resolv::DNS::Message を Ractor 内で decode/encode できるか
require "resolv"

# Construct a simple query packet via the stdlib API (off the main Ractor) so
# we can feed bytes into a child Ractor and verify decode/encode parity.
def build_query_bytes
  msg = Resolv::DNS::Message.new(0xABCD)
  msg.rd = 1
  msg.add_question("example.com.", Resolv::DNS::Resource::IN::A)
  msg.encode
end

bytes = build_query_bytes
puts "[parent] packed #{bytes.bytesize} bytes"

begin
  r = Ractor.new(bytes) do |b|
    decoded = Resolv::DNS::Message.decode(b)
    {ok: true, qname: decoded.question.first[0].to_s, qtype: decoded.question.first[1]}
  end
  # Ruby 4.0 renamed Ractor#take to Ractor#value
  result = r.respond_to?(:value) ? r.value : r.take
  puts "[ractor] result: #{result.inspect}"
rescue => e
  puts "[ractor] FAILED: #{e.class}: #{e.message}"
end
