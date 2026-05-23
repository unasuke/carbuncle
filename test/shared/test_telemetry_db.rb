# frozen_string_literal: true

require "test_helper"
require "tmpdir"
require "fileutils"
require "time"

# Phase 2 spec §6.1 / §8.1 — TelemetryDB unit tests.
#
# TelemetryDB is main-thread-only (ADR-026 / P2-S1 spike), so this suite runs
# everything in the main thread of the test process; no Ractors needed.
class TestTelemetryDB < Minitest::Test
  DB = Carbuncle::Resolver::Shared::TelemetryDB

  def setup
    @tmp = Dir.mktmpdir("telemetry_db_test")
    @path = File.join(@tmp, "stats.db")
    @db = DB.new(path: @path, retention_days: 30)
  end

  def teardown
    @db&.close
    FileUtils.rm_rf(@tmp)
  end

  def test_creates_meta_with_contract_version
    assert_equal "1", @db.meta_get("contract_version")
  end

  def test_meta_set_then_get
    @db.meta_set("greeting", "hello")
    assert_equal "hello", @db.meta_get("greeting")
    @db.meta_set("greeting", "world")
    assert_equal "world", @db.meta_get("greeting")
  end

  def test_partition_name_is_utc
    # 2026-05-23T23:59:59.999Z and 2026-05-24T00:00:00.000Z must straddle the boundary
    eve_ms = (Time.utc(2026, 5, 23, 23, 59, 59).to_f * 1000).to_i + 999
    midnight_ms = (Time.utc(2026, 5, 24, 0, 0, 0).to_f * 1000).to_i
    assert_equal "queries_20260523", @db.partition_name(eve_ms)
    assert_equal "queries_20260524", @db.partition_name(midnight_ms)
  end

  def test_insert_query_creates_partition_lazily
    assert_empty @db.partition_tables
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 23, 12, 0, 0)))
    assert_equal ["queries_20260523"], @db.partition_tables
    # second insert on same day does not duplicate
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 23, 13, 0, 0)))
    assert_equal ["queries_20260523"], @db.partition_tables
    # insert on next day adds a new partition
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 24, 0, 30, 0)))
    assert_equal %w[queries_20260523 queries_20260524].sort, @db.partition_tables.sort
  end

  def test_rollup_hour_aggregates_partition_rows
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    # 1 allow + 2 block_nxdomain + 1 hit-allow
    @db.insert_query(sample_row(ts: hour + 60, decision: "allow", cache: "miss", latency_ms: 5.0))
    @db.insert_query(sample_row(ts: hour + 120, decision: "block_nxdomain", cache: "miss", latency_ms: 0.5))
    @db.insert_query(sample_row(ts: hour + 180, decision: "block_nxdomain", cache: "miss", latency_ms: 0.4))
    @db.insert_query(sample_row(ts: hour + 240, decision: "allow", cache: "hit", latency_ms: 0.1))

    @db.rollup_hour(hour_ms, provisional: false)

    row = raw_stats_hourly(hour_ms)
    assert_equal hour_ms, row["hour"]
    assert_equal 4, row["total"]
    assert_equal 2, row["blocked"]
    assert_equal 1, row["cached"]
    assert_in_delta((5.0 + 0.5 + 0.4 + 0.1) / 4.0, row["avg_latency_ms"], 0.001)
    assert_nil row["p99_latency_ms"]
    assert_equal 0, row["provisional"]
  end

  def test_rollup_hour_with_extra_total_for_blocked_only_mode
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    # Only blocked rows are in queries_*; allows live only in in-memory counter
    @db.insert_query(sample_row(ts: hour + 60, decision: "block_nxdomain", cache: "miss", latency_ms: 0.5))
    @db.insert_query(sample_row(ts: hour + 120, decision: "block_refused", cache: "miss", latency_ms: 0.4))

    @db.rollup_hour(hour_ms, provisional: false, extra_total: 998)

    row = raw_stats_hourly(hour_ms)
    assert_equal 1000, row["total"], "extra_total + partition count"
    assert_equal 2, row["blocked"]
    assert_equal 0, row["cached"]
  end

  def test_rollup_hour_provisional_then_finalize_upserts
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.insert_query(sample_row(ts: hour + 60, decision: "allow", cache: "miss", latency_ms: 1.0))
    @db.rollup_hour(hour_ms, provisional: true)
    row1 = raw_stats_hourly(hour_ms)
    assert_equal 1, row1["total"]
    assert_equal 1, row1["provisional"]

    @db.insert_query(sample_row(ts: hour + 120, decision: "allow", cache: "miss", latency_ms: 2.0))
    @db.rollup_hour(hour_ms, provisional: false)
    row2 = raw_stats_hourly(hour_ms)
    assert_equal 2, row2["total"]
    assert_equal 0, row2["provisional"]
    assert_in_delta 1.5, row2["avg_latency_ms"], 0.001
  end

  def test_rollup_hour_with_no_rows_writes_zeros
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: false)
    row = raw_stats_hourly(hour_ms)
    assert_equal hour_ms, row["hour"]
    assert_equal 0, row["total"]
    assert_equal 0, row["blocked"]
    assert_equal 0, row["cached"]
    assert_nil row["avg_latency_ms"]
  end

  def test_drop_old_partitions_drops_older_than_retention
    # retention = 30 days; "now" = 2026-06-01
    now = Time.utc(2026, 6, 1, 0, 0, 0)
    cutoff_old = Time.utc(2026, 4, 15, 12, 0, 0) # 47 days ago, should drop
    cutoff_keep = Time.utc(2026, 5, 25, 12, 0, 0) # 7 days ago, should keep
    @db.insert_query(sample_row(ts: cutoff_old))
    @db.insert_query(sample_row(ts: cutoff_keep))
    assert_equal %w[queries_20260415 queries_20260525].sort, @db.partition_tables.sort

    dropped = @db.drop_old_partitions(now)
    assert_equal ["queries_20260415"], dropped
    assert_equal ["queries_20260525"], @db.partition_tables
  end

  def test_update_retention_changes_drop_threshold
    @db.update_retention(7)
    now = Time.utc(2026, 6, 1)
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 20))) # 12 days ago
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 28))) # 4 days ago
    dropped = @db.drop_old_partitions(now)
    assert_equal ["queries_20260520"], dropped
  end

  def test_reopening_preserves_meta_and_partitions
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 23, 12, 0, 0)))
    @db.meta_set("greeting", "persistent")
    @db.close

    db2 = DB.new(path: @path, retention_days: 30)
    begin
      assert_equal "1", db2.meta_get("contract_version")
      assert_equal "persistent", db2.meta_get("greeting")
      assert_includes db2.partition_tables, "queries_20260523"
    ensure
      db2.close
    end
  end

  private

  def sample_row(overrides = {})
    {
      ts: ((overrides[:ts] || Time.utc(2026, 5, 23, 12, 0, 0)).to_f * 1000).to_i,
      client: overrides.fetch(:client, "192.168.1.10"),
      qname: overrides.fetch(:qname, "example.com."),
      qtype: overrides.fetch(:qtype, 1),
      decision: overrides.fetch(:decision, "allow"),
      upstream: overrides.fetch(:upstream, nil),
      cache: overrides.fetch(:cache, "miss"),
      latency_ms: overrides.fetch(:latency_ms, 1.23),
      dnssec_state: overrides.fetch(:dnssec_state, nil),
      rcode: overrides.fetch(:rcode, 0)
    }
  end

  def raw_stats_hourly(hour_ms)
    db = SQLite3::Database.new(@path)
    db.results_as_hash = true
    begin
      db.execute("SELECT * FROM stats_hourly WHERE hour = ?", [hour_ms]).first
    ensure
      db.close
    end
  end
end
