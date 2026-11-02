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

  # Phase 4 — DNSSEC tally. observe_dnssec feeds an in-memory per-hour tally on
  # the writer Thread; rollup writes it into stats_hourly.dnssec_*.
  def test_observe_dnssec_rolled_up_into_columns
    tmp = Dir.mktmpdir("fiber_dnssec")
    db_path = File.join(tmp, "t.db")
    hour_ms = (Time.now.utc.to_i / 3600 * 3600) * 1000
    tel = F::Telemetry.new(db_path: db_path, retention_days: 30, engine_name: "fiber")
    tel.start
    begin
      ts = hour_ms + 1000
      3.times { tel.observe_dnssec(ts, "secure") }
      tel.observe_dnssec(ts, "bogus")
      # Trigger the same :rollup the timer Thread would, on the same queue.
      tel.instance_variable_get(:@queue).push([:rollup, hour_ms, false])

      wait_until(timeout: 5) { stats_dnssec(db_path, hour_ms) }
      row = stats_dnssec(db_path, hour_ms)
      assert_equal 3, row["dnssec_secure"]
      assert_equal 1, row["dnssec_bogus"]
    ensure
      tel.stop
      FileUtils.rm_rf(tmp)
    end
  end

  # The crux (ADR-041): under query_log=blocked_only the listener skips
  # record_query for allow rows but still calls observe_dnssec — so the allow
  # row is absent from queries_* yet counted in dnssec_*. This reproduces that
  # contract at the Telemetry seam: observe without a matching record_query.
  def test_blocked_only_allow_counted_in_dnssec_without_partition_row
    tmp = Dir.mktmpdir("fiber_dnssec_blocked_only")
    db_path = File.join(tmp, "t.db")
    hour_ms = (Time.now.utc.to_i / 3600 * 3600) * 1000
    tel = F::Telemetry.new(db_path: db_path, retention_days: 30, engine_name: "fiber")
    tel.start
    begin
      # Two secure allow queries: observed, but NOT recorded (blocked_only skip).
      2.times { tel.observe_dnssec(hour_ms + 1000, "secure") }
      tel.instance_variable_get(:@queue).push([:rollup, hour_ms, false])

      wait_until(timeout: 5) { stats_dnssec(db_path, hour_ms) }
      assert_equal 2, stats_dnssec(db_path, hour_ms)["dnssec_secure"],
        "allow queries are counted in dnssec_* even though skipped from queries_*"
      # rollup_hour creates the (empty) partition to aggregate from, but no allow
      # row was inserted — the dnssec count came purely from the in-memory tally.
      assert_equal 0, partition_row_count(db_path),
        "no allow row was persisted to queries_* (count came from the tally)"
    ensure
      tel.stop
      FileUtils.rm_rf(tmp)
    end
  end

  # Phase 6 spec F-1 (R-33): an allow row skipped from queries_* under
  # query_log: blocked_only still counts in stats_hourly's total, cached and
  # mean latency.
  def test_observe_skipped_rolled_up_into_totals
    tmp = Dir.mktmpdir("fiber_skipped")
    db_path = File.join(tmp, "t.db")
    hour_ms = (Time.now.utc.to_i / 3600 * 3600) * 1000
    tel = F::Telemetry.new(db_path: db_path, retention_days: 30, engine_name: "fiber")
    tel.start
    begin
      tel.observe_skipped({ts: hour_ms + 1000, cache: "hit", latency_ms: 1.0})
      tel.observe_skipped({ts: hour_ms + 2000, cache: "miss", latency_ms: 5.0})
      tel.instance_variable_get(:@queue).push([:rollup, hour_ms, false])

      wait_until(timeout: 5) { stats_dnssec(db_path, hour_ms) }
      row = stats_dnssec(db_path, hour_ms)
      assert_equal 2, row["total"]
      assert_equal 1, row["cached"]
      assert_in_delta 3.0, row["avg_latency_ms"], 0.001
      assert_equal 0, partition_row_count(db_path)
    ensure
      tel.stop
      FileUtils.rm_rf(tmp)
    end
  end

  # The listener side of F-1: a real allow query under blocked_only reaches
  # the tally, not the partition.
  def test_blocked_only_allow_query_counts_in_the_hourly_total
    tmp = Dir.mktmpdir("fiber_blocked_only_total")
    db_path = File.join(tmp, "t.db")
    engine, port, thread = start_fiber_engine(stub: @stub, telemetry_db_path: db_path, query_log: :blocked_only)
    begin
      2.times { ask(port, "host.example.com.", W::TYPE[:A]) }
      hour_ms = (Time.now.utc.to_i / 3600 * 3600) * 1000
      queue = engine.telemetry.instance_variable_get(:@queue)
      wait_until(timeout: 5) do
        queue.push([:rollup, hour_ms, true])
        sleep 0.05
        (stats_dnssec(db_path, hour_ms) || {})["total"].to_i >= 2
      end
      row = stats_dnssec(db_path, hour_ms)
      assert_equal 2, row["total"]
      assert_equal 0, row["blocked"]
      assert_equal 1, row["cached"], "the second ask is a cache hit"
      refute_nil row["avg_latency_ms"]
      assert_equal 0, partition_row_count(db_path), "allow rows stay out of queries_*"
    ensure
      stop_fiber_engine(engine, thread)
      FileUtils.rm_rf(tmp)
    end
  end

  private

  def stats_dnssec(db_path, hour_ms)
    db = SQLite3::Database.new(db_path)
    db.results_as_hash = true
    db.execute("SELECT * FROM stats_hourly WHERE hour = ?", [hour_ms]).first
  ensure
    db&.close
  end

  def partition_row_count(db_path)
    db = SQLite3::Database.new(db_path)
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'queries_%'").map { |r| r[0] }
    tables.sum { |t| db.execute("SELECT COUNT(*) FROM #{t}").first[0] }
  ensure
    db&.close
  end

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
