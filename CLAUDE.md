# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A from-scratch **full-service DNS resolver written in Ruby**: iterative resolution from the root, DNSSEC validation, pi-hole-style blocking, DNS-over-TLS in both directions, SQLite telemetry, and a JSON-RPC control plane. Phases 0 through 5 are implemented and the resolver runs in production.

The gem is packaged as a Ruby/C hybrid only by accident of scaffolding. **The C extension is empty** — `ext/carbuncle/carbuncle.c` just defines the `Carbuncle` module — but `lib/carbuncle.rb` still `require`s it, so **`rake compile` must have run before anything loads**. Everything real is Ruby.

`allowed_push_host` points at `rubygems.invalid` deliberately: this is deployed from source (`deploy/systemd/`, `docs/operations.md`), never pushed to a gem server.

## Common commands

- `bin/setup` — install dependencies (`bundle install`).
- `bundle exec rake` — default: `clobber compile test standard steep` (steep only if the gem is installed).
- `bundle exec rake compile` — build the C ext into `lib/carbuncle/carbuncle.so`.
- `bundle exec rake test TEST=test/pure/wire/test_codec.rb TESTOPTS="--name=/pattern/"` — single file / filtered.
- `bundle exec ruby -Ilib -Itest -Itest/support test/engines/fiber/test_dot_listener_e2e.rb` — run one file directly; faster than `rake test` when iterating, and the way to run engine E2E tests.
- `bundle exec standardrb` / `standardrb --fix` — lint.
- `bundle exec rake steep` — RBS type check (`sig/`, config in `Steepfile`).
- `bundle exec rake fuzz:wire` / `fuzz:iterative` — smoke-fuzz the decoders against the seed corpus.
- `bundle exec rake e2e:dig` — stub authoritative server + resolver + real `dig` (needs `dig` on PATH).
- `bundle exec rake conformance:knot` — 3-way engine conformance against a Knot DNS fixture (`docker compose up` first; see `compose.yml`).
- `bundle exec rake control:smoke` — exercise all six control-plane JSON-RPC methods.

**The full `rake` run takes ~90 seconds.** It has been killed by tool timeouts before; run it in the background and read the log rather than waiting on it in the foreground.

Ruby: `.ruby-version` is 4.0.5, the gemspec allows `>= 3.2.0`, CI runs the `4.0` line, and `.standard.yml` pins the lint target to 3.2.

## Executables (`exe/`)

| Binary | Purpose |
|--------|---------|
| `carbuncle-resolver` | the daemon (both engines, config via `--config`) |
| `carbuncle-resolve` | one-shot resolution, for debugging |
| `carbuncle-sync-resolver` | the reference SyncDriver as a server |
| `carbuncle-telemetry` | read-only summary of the SQLite stats DB |

## Architecture

Three layers, and the split is the load-bearing idea:

- **`lib/carbuncle/resolver/pure/`** — no IO, no threads. Wire codec, the iterative resolution state machine (returns *effect descriptors* rather than performing IO), policy matching, cache structures, DNSSEC validation. Unit-testable without sockets.
- **`lib/carbuncle/resolver/shared/`** — code both engines need: `Config`, `Limits`, TLS contexts, DNSSEC orchestration, telemetry writer/DB/summary, control plane, JSON logger.
- **`lib/carbuncle/resolver/engines/`** — the concurrency strategies that drive the pure layer:
  - `fiber/` — one reactor thread on the `async` gem. **This is what production runs.**
  - `ractor/` — one Ractor per component (listener workers, iterators, cache, telemetry).
  - `reference/sync_driver.rb` — the simple blocking implementation, used as the correctness oracle.

All three must agree: `test/engines/conformance/` runs the same cases through every engine and compares.

**The engines are structurally different in ways that matter.** The Fiber listener spawns a fiber per accepted connection (so connection counts need explicit caps); a Ractor listener worker serves one connection at a time and is bounded by `workers_per_listener`. Do not assume a change to one applies to the other — check.

## Where the design lives

- `dns-resolver-design.md` — **the primary reference.** Section 13 is the ADR list (ADR-001 onwards); read the relevant ADR before changing behaviour it covers. Superseded decisions are struck through and point at the ADR that replaced them.
- `dns-resolver-phase{0,1,1.5,2,2.5,3,4}-spec.md` — per-phase specs with a `Current Status` checklist each.
- `docs/` — operational guides: `operations.md` (deploy, systemd, fd budget), `dot.md`, `dnssec.md`, `telemetry-schema.md`, `control-plane.md`, plus the engine notes and perf writeups. Vendored RFC text lives here too and is **untracked on purpose** — never `git add docs/rfc*.txt`.
- `control/openapi.yaml` + `control/schema/v1.sql` — the external contract (`contract_version = 1`). Telemetry columns may be added additively without a version bump; readers select by name.

When you change behaviour that an ADR describes, update the ADR in the same commit. Several ADRs carry a correction note recording what was originally wrong and why — that pattern is deliberate, keep it.

## Testing notes

- Minitest under `test/`, mirroring the lib layout (`pure/`, `shared/`, `engines/`, `reference/`, `control/`, `fuzz/`, `e2e/`, `perf/`).
- `test/support/` has the fixtures that make network-free testing possible: `stub_authoritative.rb`, `stub_dot_server.rb`, `tls_fixtures.rb` (self-signed **and** a root→intermediate→leaf chain), `dnssec_signer.rb`, `wire_builder.rb`, golden vectors.
- Engine E2E tests boot a real engine on a random port and speak the real protocol. They need `-Itest/support`.
- 7 tests skip by default; they need the Knot fixture from `compose.yml`.

**Fixtures encode assumptions, and that is where bugs hide.** Real bugs shipped because a DoT test reconnected each time (missing that connections must persist) and because the TLS fixture was a single self-signed cert (missing that intermediates must be presented). When a test passes but production does not, suspect the fixture before the code.

## Gotchas

- `task build: :compile` overrides bundler/gem_tasks, so `rake build` compiles rather than packaging. Use `gem build carbuncle.gemspec` if you actually want a `.gem`.
- `extconf.rb` sets `-fvisibility=hidden`; C functions callable from outside the `.so` need `RUBY_FUNC_EXPORTED`.
- `sig/` must stay in sync or `rake steep` fails — adding a field to a `Data.define` means editing the matching `.rbs`.
- `Limits` is a frozen `Data`; use `LIMITS_V0.with(key: value)` in tests rather than constructing one.
- Verifying a DoT server with `kdig +tls` / `dig +tls` proves very little: neither validates the certificate chain nor reuses the connection, so both walked straight past shipped bugs. Use `openssl s_client -verify_return_error`, or a client that actually reuses connections.
