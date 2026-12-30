# frozen_string_literal: true

require "bundler/gem_tasks"
require "minitest/test_task"

Minitest::TestTask.create

require "standard/rake"

namespace :fuzz do
  desc "Smoke-fuzz Pure::Wire.decode against the seed corpus"
  task :wire do
    ruby "-Ilib", "-Itest/support", "test/fuzz/test_fuzz_wire.rb"
  end

  desc "Smoke-fuzz Pure::Iterative.apply_response against the seed corpus"
  task :iterative do
    ruby "-Ilib", "-Itest/support", "test/fuzz/test_fuzz_iterative.rb"
  end
end

namespace :e2e do
  desc "Run the dig-based E2E (stub authoritative server + sync resolver + dig). Requires dig on PATH."
  task :dig do
    require_relative "test/e2e/dig_runner"
    E2EDigRunner.run!
  end
end

namespace :conformance do
  desc "Run the conformance tests against the Knot DNS fixture (docker compose up and setup-dnssec.sh beforehand; see test/support/knot/README.md)"
  task :knot do
    # Required from -e, not with -r: -r files load before bundler/setup.
    requires = %w[test_knot test_knot_adot test_dnssec].map { |t| %(require "./test/engines/conformance/#{t}.rb") }
    sh({"KNOT_REQUIRED" => "1"}, "bundle", "exec", "ruby", "-Ilib", "-Itest", "-Itest/support", "-e", requires.join("; "))
  end
end

namespace :control do
  desc "Smoke-test the Control Plane: spawn a ControlPlaneRactor and call all 6 JSON-RPC methods over the token-auth path"
  task :smoke do
    require_relative "test/control/smoke_runner"
    ControlSmokeRunner.run!
  end
end

steep_loaded =
  begin
    require "steep/rake_task"
    true
  rescue LoadError
    false
  end

if steep_loaded
  Steep::RakeTask.new
end

default_tasks = %i[test standard]
default_tasks << :steep if steep_loaded
task default: default_tasks
