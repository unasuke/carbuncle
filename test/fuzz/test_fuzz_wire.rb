# frozen_string_literal: true

# Fuzz harness skeleton for Pure::Wire.decode.
#
# Usage (Phase 0): repeatedly invoked by `rake fuzz:wire` (or by a Ruby-aware
# fuzzer such as ruzzy/kisaten — final selection lives in
# spikes/ractor_compat/fuzzer.md). Reads one packet from stdin (or all `.bin`
# files in test/support/golden_vectors as a smoke run when stdin is a tty)
# and feeds the byte sequence into Pure::Wire.decode. Only crashes count as
# failures — DecodeError is expected.
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "carbuncle"

W = Carbuncle::Resolver::Pure::Wire

def fuzz_once(bytes)
  W.decode(bytes)
rescue W::DecodeError
  # expected
rescue => e
  warn "[fuzz_wire] unexpected #{e.class}: #{e.message}"
  raise
end

if $stdin.tty?
  Dir[File.expand_path("../support/golden_vectors/*.bin", __dir__)].each do |path|
    fuzz_once(File.binread(path))
  end
  puts "fuzz_wire: smoke-tested #{Dir[File.expand_path("../support/golden_vectors/*.bin", __dir__)].length} corpus entries"
else
  fuzz_once($stdin.binmode.read)
end
