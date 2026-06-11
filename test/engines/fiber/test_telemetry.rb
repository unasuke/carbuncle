# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "tmpdir"
require "fileutils"
require "sqlite3"
require_relative "support/fiber_helper"

# Phase 3 spec §6.6 / §7 — FiberEngine telemetry: resolved queries land in the
# SQLite partition via the dedicated writer Thread (query_log: full records
# allow rows too).
class TestFiberTelemetry < Minitest::Test
  include FiberHelper

  def setup
    @stub = build_example_stub
    @stub.start
    @tmp = Dir.mktmpdir("fiber_telemetry")
    @db_path = File.join(@tmp, "telemetry.db")
    @engine, @port, @thread = start_fiber_engine(
      stub: @stub, telemetry_db_path: @db_path, query_log: :full
    )
  end

  def teardown
    stop_fiber_engine(@engine, @thread)
    @stub.stop
    FileUtils.rm_rf(@tmp)
  end

  def test_resolved_query_is_recorded_to_sqlite
    3.times { ask(@port, "host.example.com.", W::TYPE[:A]) }
    # Let the writer Thread drain the queue.
    wait_until(timeout: 5) { (@engine.stats[:queries_recorded] || 0) >= 1 }

    rows = read_query_rows
    refute_empty rows, "expected at least one telemetry row in SQLite"
    host_rows = rows.select { |r| r["qname"] == "host.example.com." }
    refute_empty host_rows, "expected a row for host.example.com."
    assert_equal "allow", host_rows.first["decision"]
    assert_equal Carbuncle::Resolver::Pure::Wire::TYPE[:A], host_rows.first["qtype"]
    assert_equal "fiber", host_rows.first["engine"], "FiberEngine must stamp engine='fiber'"
  end

  private

  # Open a second read-only connection (WAL allows concurrent readers) and
  # gather rows from every queries_* partition.
  def read_query_rows
    db = SQLite3::Database.new(@db_path)
    db.results_as_hash = true
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'queries_%'").map { |r| r["name"] || r[0] }
    tables.flat_map { |t| db.execute("SELECT * FROM #{t}") }
  ensure
    db&.close
  end
end
