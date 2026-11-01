# frozen_string_literal: true

# Fuzz harness skeleton for Pure::Wire.decode.
#
# Usage (Phase 0): repeatedly invoked by `rake fuzz:wire` (or by a Ruby-aware
# fuzzer such as ruzzy/kisaten — final selection lives in
# spikes/ractor_compat/fuzzer.md). Reads one packet from stdin (or all `.bin`
# files in test/support/golden_vectors as a smoke run otherwise)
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
  puts "fuzz_wire: smoke-tested #{Dir[File.expand_path("../support/golden_vectors/*.bin", __dir__)].length} corpus entries"
end
