# frozen_string_literal: true

require_relative "lib/carbuncle/version"

Gem::Specification.new do |spec|
  spec.name = "carbuncle"
  spec.version = Carbuncle::VERSION
  spec.authors = ["Yusuke Nakamura"]
  spec.email = ["yusuke1994525@gmail.com"]

  spec.summary = "Full-service DNS resolver in Ruby with pluggable concurrency engines and pi-hole-style domain blocking"
  spec.description = "A from-scratch full-service DNS resolver in Ruby: a pure logic layer over " \
    "pluggable engine backends (Ractor today, Fiber planned), with pi-hole-style domain blocking and " \
    "SQLite telemetry for home-network use."
  spec.homepage = "https://github.com/unasuke/carbuncle"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"
  # No public release: carbuncle is deployed via `gem build` + git push (see
  # docs/operations.md §9), not pushed to a gem server. allowed_push_host is
  # kept as a guard so `gem push` / `rake release` cannot accidentally publish
  # to rubygems.org. `.invalid` is a reserved TLD (RFC 6761) that never
  # resolves; set this to a real host only when public release is intended.
  spec.metadata["allowed_push_host"] = "https://rubygems.invalid"
  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/unasuke/carbuncle"
  spec.metadata["changelog_uri"] = "https://github.com/unasuke/carbuncle/blob/main/CHANGELOG.md"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ Gemfile .gitignore test/ .github/ .standard.yml])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]

  spec.add_dependency "logger", "~> 1.7"
  spec.add_dependency "json", "~> 2.7"
  # Base64 for DNSSEC trust anchors / managed keys and DoH GET. A bundled
  # gem, not a default one, since Ruby 3.4: under bundler it loads only if
  # the lockfile has it, and until this line it came in only through a
  # development dependency, so the Docker image (without development)
  # could not load carbuncle at all.
  spec.add_dependency "base64", "~> 0.3"
  spec.add_dependency "sqlite3", "~> 2.9"
  # Phase 3 FiberEngine: async supplies the Fiber.scheduler / reactor. The
  # engine uses plain Ruby sockets under the scheduler (no Async::IO). Pinned
  # pessimistically; io-event (C ext) builds natively on aarch64 (Pi).
  spec.add_dependency "async", "~> 2.0"
  # Phase 5 DoH (ADR-055): the HTTP/2 server. Pure Ruby (no C extension), so it
  # adds an HTTP/2 state machine to the attack surface but not a memory-unsafe
  # one — see docs/security-tracking.md. Pinned tight because it is pre-1.0.
  # Loaded lazily by DohListener; a resolver without `listen.doh` never
  # requires it.
  spec.add_dependency "async-http", "~> 0.99"

  # For more information and examples about making a new gem, check out our
  # guide at: https://bundler.io/guides/creating_gem.html
end
