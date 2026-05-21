# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status

Freshly scaffolded gem from `bundle gem --ext=c`. The README, gemspec summary/description, and `allowed_push_host` still contain placeholder TODOs. `lib/carbuncle.rb` and `ext/carbuncle/carbuncle.c` only define the empty `Carbuncle` module — there is no real implementation yet.

## Common commands

- `bin/setup` — install dependencies (`bundle install`).
- `bundle exec rake` — default task: `clobber compile test standard` (clean artifacts, build C ext, run tests, lint).
- `bundle exec rake compile` — build the C extension into `lib/carbuncle/carbuncle.{so,bundle}` (also aliased as `rake build`).
- `bundle exec rake test` — run Minitest suite.
- `bundle exec rake test TEST=test/test_carbuncle.rb TESTOPTS="--name=/pattern/"` — run a single test file / filter by name.
- `bundle exec standardrb` (or `rake standard`) — lint; `standardrb --fix` to auto-correct.
- `bin/console` — IRB with the gem preloaded.
- `bundle exec rake install` / `rake release` — install locally / cut a release (release pushes a git tag and the `.gem` to RubyGems; `allowed_push_host` in the gemspec must be set first).

Ruby support: gemspec requires `>= 3.2.0`; CI (`.github/workflows/main.yml`) runs only Ruby `4.0.4`. `.standard.yml` pins the lint target to `3.2`.

## Architecture

The gem is a Ruby/C hybrid:

- `lib/carbuncle.rb` is the entry point. It loads `lib/carbuncle/version.rb` (pure Ruby `VERSION` constant) and then `require "carbuncle/carbuncle"`, which resolves to the compiled native extension.
- `ext/carbuncle/extconf.rb` produces a Makefile that builds `carbuncle/carbuncle` (so the require path matches). It sets `-fvisibility=hidden` by default, so any C function meant to be callable from outside the shared object (beyond `Init_carbuncle`) must be marked `RUBY_FUNC_EXPORTED`.
- `ext/carbuncle/carbuncle.c` defines `Init_carbuncle`, which creates the top-level `Carbuncle` module. Ruby-side code in `lib/carbuncle.rb` then reopens that module to add pure-Ruby additions (currently just `Carbuncle::Error`). When adding C-defined classes/methods, define them inside `Init_carbuncle` and, if needed, reopen them from Ruby in `lib/carbuncle.rb`.
- `Rakefile` wires `Rake::ExtensionTask` so `rake compile` drops the built artifact into `lib/carbuncle/`, which is why the runtime `require "carbuncle/carbuncle"` works in development without installing the gem. `task build: :compile` overrides bundler/gem_tasks' default `build` so `rake build` compiles instead of packaging — use `rake release` (or `gem build carbuncle.gemspec` directly) when you actually want a `.gem`.
- `sig/carbuncle.rbs` holds RBS type signatures; keep them in sync when adding public Ruby API.
- Tests are Minitest under `test/`, loaded via `test/test_helper.rb` which prepends `lib/` to `$LOAD_PATH` — tests run against the freshly compiled extension in-tree, not an installed gem.
