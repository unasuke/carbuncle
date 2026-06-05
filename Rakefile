# frozen_string_literal: true

require "bundler/gem_tasks"
require "minitest/test_task"

Minitest::TestTask.create

require "standard/rake"

require "rake/extensiontask"

task build: :compile

GEMSPEC = Gem::Specification.load("carbuncle.gemspec")

Rake::ExtensionTask.new("carbuncle", GEMSPEC) do |ext|
  ext.lib_dir = "lib/carbuncle"
end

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
  desc "Run conformance test against Knot DNS fixture (docker compose must be up beforehand)"
  task :knot do
    sh "bundle exec ruby -Ilib -Itest -Itest/support test/engines/conformance/test_knot.rb"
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

default_tasks = %i[clobber compile test standard]
default_tasks << :steep if steep_loaded
task default: default_tasks
