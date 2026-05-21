# Golden vectors

Each `.bin` is a raw DNS wire-format packet (ASCII-8BIT). The matching `.json`
records the expected decoded structure (Phase 0 representation of
`Carbuncle::Resolver::Pure::Wire::Message`).

`test/pure/wire/test_codec.rb` enumerates this directory with `Dir.glob` and
asserts:

1. `Pure::Wire.decode(bin)` produces a `Message` whose JSON form equals the
   companion `.json` (header / counts / questions / RRs match).
2. Re-encoding via `Pure::Wire.encode` produces bytes that decode back to the
   same value (the codec is not bit-for-bit round-trip stable because we do not
   emit compression pointers).
