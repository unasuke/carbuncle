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

task default: %i[clobber compile test standard]
