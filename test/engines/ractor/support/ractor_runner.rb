# frozen_string_literal: true

# Phase 1 spec §8.1 (Q19) — minitest helper that tracks spawned Ractors
# and force-stops them in teardown to prevent leaks across tests.
class RactorRunner
  def initialize
    @ractors = []
  end

  def register(name, ractor)
    @ractors << [name, ractor]
    ractor
  end

  def teardown
    @ractors.each do |_name, r|
      r << :stop
    rescue Ractor::ClosedError
      # already gone
    rescue
      nil
    end
    @ractors.each do |_name, r|
      Timeout.timeout(2) { r.value }
    rescue
      nil
    end
    @ractors.clear
  end
end

require "timeout"
