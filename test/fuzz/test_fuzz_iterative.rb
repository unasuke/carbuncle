# frozen_string_literal: true

# Fuzz harness skeleton for Pure::Iterative.apply_response.
# Feeds an arbitrary byte sequence (from stdin or seed corpus) into apply_response
# starting from a primed State. apply_response must never crash; it should either
# return a State with phase=:failed or retry/proceed without raising.
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../support", __dir__)
require "carbuncle"
require "wire_builder"

W = Carbuncle::Resolver::Pure::Wire
I = Carbuncle::Resolver::Pure::Iterative
S = Carbuncle::Resolver::Shared

def fuzz_once(bytes)
  root_hints = [
    I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: IPAddr.new("127.0.0.1").freeze,
      ttl: 3600, zone_cut: "."
    )
  ]
  query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
  state = I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints)
  state = I.apply_cache_hit(state, nil)
  state = I.apply_clock(state, 1.0)
  state = I.apply_random_bytes(state, ("\x00" * 18).b)
  result = I.apply_response(state, bytes, IPAddr.new("127.0.0.1"))
  raise "phase regressed to non-terminal :need_cache" if result.phase == :need_cache
rescue => e
  warn "[fuzz_iterative] unexpected #{e.class}: #{e.message}"
  raise
end

# Read one input from stdin only when this file is run directly with stdin
# piped in (`rake fuzz:*`, or a fuzzer feeding it). `rake test` also loads it
# (the name matches test_*.rb); there it smoke-tests the seed corpus, whatever
# stdin is — reading stdin at load time hung any `rake test` run whose stdin
# never closes, such as one started in the background.
if __FILE__ == $PROGRAM_NAME && !$stdin.tty?
  fuzz_once($stdin.binmode.read)
else
  Dir[File.expand_path("../support/golden_vectors/*.bin", __dir__)].each do |path|
    fuzz_once(File.binread(path))
  end
  puts "fuzz_iterative: smoke-tested seed corpus"
end
