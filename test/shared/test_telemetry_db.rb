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

    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor")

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

    @db.rollup_hour(hour_ms, provisional: false, extra_total: 998, engine: "ractor")

    row = raw_stats_hourly(hour_ms)
    assert_equal 1000, row["total"], "extra_total + partition count"
    assert_equal 2, row["blocked"]
    assert_equal 0, row["cached"]
  end

  # Phase 6 spec F-1 (R-33): no engine passed extra_total, so under
  # query_log: blocked_only stats_hourly counted only blocked queries (a block
  # rate of ~100%). The allow rows' tally now also feeds cached and the mean
  # latency, which is taken over every query of the hour.
  def test_rollup_hour_folds_the_skipped_allow_tally_in
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i
    @db.insert_query(sample_row(ts: hour + 60, decision: "block_nxdomain", cache: "miss", latency_ms: 1.0, engine: "fiber"))
    @db.insert_query(sample_row(ts: hour + 120, decision: "block_nxdomain", cache: "miss", latency_ms: 3.0, engine: "fiber"))

    @db.rollup_hour(hour_ms, engine: "fiber", extra_total: 8, extra_cached: 6, extra_latency_sum_ms: 36.0)

    row = raw_stats_hourly(hour_ms)
    assert_equal 10, row["total"]
    assert_equal 2, row["blocked"]
    assert_equal 6, row["cached"]
    assert_in_delta 4.0, row["avg_latency_ms"], 0.001, "(1 + 3 + 36) / 10"

    fiber = raw_by_engine(hour_ms).find { |r| r["engine"] == "fiber" }
    assert_equal 10, fiber["total"]
    assert_equal 6, fiber["cached"]
    assert_in_delta 4.0, fiber["avg_latency_ms"], 0.001
  end

  def test_rollup_hour_with_only_the_tally
    hour_ms = (Time.utc(2026, 5, 23, 12, 0, 0).to_f * 1000).to_i
    @db.rollup_hour(hour_ms, engine: "fiber", extra_total: 2, extra_cached: 1, extra_latency_sum_ms: 5.0)
    row = raw_stats_hourly(hour_ms)
    assert_equal 2, row["total"]
    assert_in_delta 2.5, row["avg_latency_ms"], 0.001
  end

  def test_rollup_hour_with_no_queries_has_no_mean_latency
    hour_ms = (Time.utc(2026, 5, 23, 12, 0, 0).to_f * 1000).to_i
    @db.rollup_hour(hour_ms, engine: "fiber")
    assert_nil raw_stats_hourly(hour_ms)["avg_latency_ms"]
  end

  def test_tally_skipped_accumulates_per_hour
    tally = {}
    DB.tally_skipped(tally, 3_600_000, true, 2.5)
    DB.tally_skipped(tally, 3_600_000, false, 1.5)
    DB.tally_skipped(tally, 7_200_000, true, 1.0)
    assert_equal({total: 2, cached: 1, latency_sum_ms: 4.0}, tally[3_600_000])
    assert_equal({total: 1, cached: 1, latency_sum_ms: 1.0}, tally[7_200_000])
  end

  def test_rollup_hour_provisional_then_finalize_upserts
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.insert_query(sample_row(ts: hour + 60, decision: "allow", cache: "miss", latency_ms: 1.0))
    @db.rollup_hour(hour_ms, provisional: true, engine: "ractor")
    row1 = raw_stats_hourly(hour_ms)
    assert_equal 1, row1["total"]
    assert_equal 1, row1["provisional"]

    @db.insert_query(sample_row(ts: hour + 120, decision: "allow", cache: "miss", latency_ms: 2.0))
    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor")
    row2 = raw_stats_hourly(hour_ms)
    assert_equal 2, row2["total"]
    assert_equal 0, row2["provisional"]
    assert_in_delta 1.5, row2["avg_latency_ms"], 0.001
  end

  def test_rollup_hour_with_no_rows_writes_zeros
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor")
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

  # Phase 3 — engine column.

  # The listeners hand over the client address and the qname BINARY-encoded
  # (recvfrom / peeraddr / Wire.decode). Bound as they were, sqlite3 stored
  # them as BLOBs, which `WHERE client = '…'` never matched.
  def test_insert_query_stores_binary_strings_as_text
    @db.insert_query(sample_row(client: "100.85.79.7".b, qname: "Example.COM.".b, upstream: "192.0.2.53".b))
    with_raw_db do |db|
      types = db.execute("SELECT typeof(client) AS c, typeof(qname) AS q, typeof(upstream) AS u FROM queries_20260523").first
      assert_equal %w[text text text], types.values_at("c", "q", "u")
      n = db.execute("SELECT COUNT(*) AS n FROM queries_20260523 WHERE client = '100.85.79.7' AND qname = 'Example.COM.'")
      assert_equal 1, n.first["n"]
    end
  end

  def test_insert_query_keeps_bytes_that_are_not_utf8
    @db.insert_query(sample_row(qname: "\xFFbad.example.".b))
    with_raw_db do |db|
      row = db.execute("SELECT typeof(qname) AS t, hex(qname) AS h FROM queries_20260523").first
      assert_equal "text", row["t"]
      assert_equal "\xFFbad.example.".b.unpack1("H*").upcase, row["h"]
    end
  end

  def test_insert_query_records_engine
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 23, 12, 0, 0), engine: "fiber"))
    rows = raw_query_rows("queries_20260523")
    assert_equal ["fiber"], rows.map { |r| r["engine"] }
  end

  def test_migrates_pre_engine_partition_backfilling_ractor
    # Simulate a partition created before the engine column existed.
    raw = SQLite3::Database.new(@path)
    raw.execute(<<~SQL)
      CREATE TABLE queries_20260523 (
        ts INTEGER NOT NULL, client TEXT NOT NULL, qname TEXT NOT NULL, qtype INTEGER NOT NULL,
        decision TEXT NOT NULL, upstream TEXT, cache TEXT NOT NULL, latency_ms REAL NOT NULL,
        dnssec_state TEXT, rcode INTEGER NOT NULL )
    SQL
    raw.execute(
      "INSERT INTO queries_20260523 (ts,client,qname,qtype,decision,upstream,cache,latency_ms,dnssec_state,rcode) " \
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
      [(Time.utc(2026, 5, 23, 12).to_f * 1000).to_i, "10.0.0.1", "old.", 1, "allow", nil, "miss", 2.0, nil, 0]
    )
    raw.close

    # A new insert triggers the migration (ALTER ADD ... NOT NULL DEFAULT 'ractor').
    @db.insert_query(sample_row(ts: Time.utc(2026, 5, 23, 13), qname: "new.", engine: "fiber"))

    rows = raw_query_rows("queries_20260523").sort_by { |r| r["qname"] }
    assert_equal({"new." => "fiber", "old." => "ractor"}, rows.to_h { |r| [r["qname"], r["engine"]] },
      "pre-engine rows backfill to ractor; new rows keep their engine")

    col = raw_table_info("queries_20260523").find { |c| c["name"] == "engine" }
    assert_equal 1, col["notnull"], "engine column must be NOT NULL after migration"
  end

  def test_rollup_hour_breaks_down_by_engine
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.insert_query(sample_row(ts: hour + 60, engine: "ractor", decision: "allow", cache: "hit"))
    @db.insert_query(sample_row(ts: hour + 120, engine: "ractor", decision: "block_nxdomain"))
    @db.insert_query(sample_row(ts: hour + 180, engine: "fiber", decision: "allow", cache: "miss"))

    # Current engine = fiber; extra_total (blocked_only allows) attributed to it.
    @db.rollup_hour(hour_ms, provisional: false, extra_total: 4, engine: "fiber")

    by_engine = raw_by_engine(hour_ms).to_h { |r| [r["engine"], r] }
    assert_equal %w[fiber ractor], by_engine.keys.sort

    assert_equal 5, by_engine["fiber"]["total"], "1 partition row + 4 extra_total"
    assert_equal 0, by_engine["fiber"]["blocked"]
    assert_equal 0, by_engine["fiber"]["cached"]

    assert_equal 2, by_engine["ractor"]["total"]
    assert_equal 1, by_engine["ractor"]["blocked"]
    assert_equal 1, by_engine["ractor"]["cached"]

    # stats_hourly keeps the combined total (3 partition + 4 extra).
    assert_equal 7, raw_stats_hourly(hour_ms)["total"]
  end

  # Phase 4 — DNSSEC aggregate columns.

  def test_rollup_hour_writes_dnssec_columns_from_extra_dnssec
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor",
      extra_dnssec: {"secure" => 120, "insecure" => 30, "bogus" => 2, "indeterminate" => 848})

    row = raw_stats_hourly(hour_ms)
    assert_equal 120, row["dnssec_secure"]
    assert_equal 30, row["dnssec_insecure"]
    assert_equal 2, row["dnssec_bogus"]
    assert_equal 848, row["dnssec_indeterminate"]
  end

  def test_rollup_hour_dnssec_ignores_unknown_keys_and_defaults_missing
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    # "future_state" must be ignored; insecure/bogus/indeterminate default to 0.
    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor",
      extra_dnssec: {"secure" => 5, "future_state" => 99})

    row = raw_stats_hourly(hour_ms)
    assert_equal 5, row["dnssec_secure"]
    assert_equal 0, row["dnssec_insecure"]
    assert_equal 0, row["dnssec_bogus"]
    assert_equal 0, row["dnssec_indeterminate"]
  end

  def test_rollup_hour_with_empty_dnssec_writes_zeros
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor")
    row = raw_stats_hourly(hour_ms)
    assert_equal 0, row["dnssec_secure"]
    assert_equal 0, row["dnssec_indeterminate"]
  end

  def test_rollup_hour_provisional_then_finalize_replaces_dnssec
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: true, engine: "ractor",
      extra_dnssec: {"secure" => 3})
    assert_equal 3, raw_stats_hourly(hour_ms)["dnssec_secure"]

    # Finalize with the accumulated-so-far tally (REPLACE, not add).
    @db.rollup_hour(hour_ms, provisional: false, engine: "ractor",
      extra_dnssec: {"secure" => 7, "bogus" => 1})
    row = raw_stats_hourly(hour_ms)
    assert_equal 7, row["dnssec_secure"], "REPLACE, not accumulate"
    assert_equal 1, row["dnssec_bogus"]
    assert_equal 0, row["provisional"]
  end

  def test_rollup_hour_attributes_dnssec_to_current_engine_only
    hour = Time.utc(2026, 5, 23, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i

    # Both engines have partition rows this hour, but the dnssec tally is the
    # current engine's (fiber) in-memory count — attributed wholly to fiber.
    @db.insert_query(sample_row(ts: hour + 60, engine: "ractor", decision: "block_nxdomain"))
    @db.insert_query(sample_row(ts: hour + 120, engine: "fiber", decision: "allow"))

    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_dnssec: {"secure" => 9, "insecure" => 4})

    by_engine = raw_by_engine(hour_ms).to_h { |r| [r["engine"], r] }
    assert_equal 9, by_engine["fiber"]["dnssec_secure"]
    assert_equal 4, by_engine["fiber"]["dnssec_insecure"]
    assert_equal 0, by_engine["ractor"]["dnssec_secure"], "non-current engine gets 0 dnssec"
    assert_equal 0, by_engine["ractor"]["dnssec_insecure"]

    # stats_hourly carries the same tally.
    assert_equal 9, raw_stats_hourly(hour_ms)["dnssec_secure"]
  end

  def test_migrates_pre_existing_stats_tables_adding_dnssec_columns
    path = File.join(@tmp, "old_stats.db")
    raw = SQLite3::Database.new(path)
    # stats tables as they existed before Phase 4 (no dnssec_* columns).
    raw.execute(<<~SQL)
      CREATE TABLE stats_hourly (
        hour INTEGER PRIMARY KEY, total INTEGER NOT NULL DEFAULT 0,
        blocked INTEGER NOT NULL DEFAULT 0, cached INTEGER NOT NULL DEFAULT 0,
        avg_latency_ms REAL, p99_latency_ms REAL, provisional INTEGER NOT NULL DEFAULT 0 )
    SQL
    raw.execute(<<~SQL)
      CREATE TABLE stats_hourly_by_engine (
        hour INTEGER NOT NULL, engine TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0,
        blocked INTEGER NOT NULL DEFAULT 0, cached INTEGER NOT NULL DEFAULT 0,
        avg_latency_ms REAL, p99_latency_ms REAL, provisional INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (hour, engine) )
    SQL
    raw.execute("INSERT INTO stats_hourly (hour, total, blocked, cached) VALUES (?, ?, ?, ?)",
      [3_600_000, 50, 5, 10])
    raw.execute("INSERT INTO stats_hourly_by_engine (hour, engine, total) VALUES (?, ?, ?)",
      [3_600_000, "ractor", 50])
    raw.close

    db2 = DB.new(path: path, retention_days: 30)
    begin
      %w[stats_hourly stats_hourly_by_engine].each do |table|
        cols = with_raw_db_at(path) { |db| db.execute("PRAGMA table_info(#{table})").map { |c| c["name"] } }
        DB::DNSSEC_STATES.each do |state|
          assert_includes cols, "dnssec_#{state}", "#{table} must gain dnssec_#{state}"
        end
      end

      # Existing row is preserved and backfilled to 0 on the new columns.
      row = with_raw_db_at(path) { |db| db.execute("SELECT * FROM stats_hourly WHERE hour = 3600000").first }
      assert_equal 50, row["total"]
      assert_equal 0, row["dnssec_secure"]
      assert_equal 0, row["dnssec_indeterminate"]
    ensure
      db2.close
    end
  end

  # Phase 5 — DoT layer-2 counters (ADR-051). Same contract as the DNSSEC
  # tally: never derived from the partition, REPLACE on finalize, unknown keys
  # ignored, attributed to the current engine only.

  def test_rollup_hour_writes_dot_columns_from_extra_dot
    hour_ms = (Time.utc(2026, 8, 11, 12, 0, 0).to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_dot: {"listener_handshake_ok" => 12, "listener_handshake_fail" => 3,
                  "iterator_handshake_ok" => 40, "iterator_query_fail" => 1})

    row = raw_stats_hourly(hour_ms)
    assert_equal 12, row["dot_listener_handshake_ok"]
    assert_equal 3, row["dot_listener_handshake_fail"]
    assert_equal 40, row["dot_iterator_handshake_ok"]
    assert_equal 1, row["dot_iterator_query_fail"]
    assert_equal 0, row["dot_iterator_handshake_fail"], "missing keys default to 0"
    assert_equal 0, row["dot_iterator_all_failed"]
  end

  def test_rollup_hour_dot_ignores_unknown_keys
    hour_ms = (Time.utc(2026, 8, 11, 12, 0, 0).to_f * 1000).to_i
    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_dot: {"listener_handshake_ok" => 2, "listener_reused_connection" => 99})
    row = raw_stats_hourly(hour_ms)
    assert_equal 2, row["dot_listener_handshake_ok"]
  end

  def test_rollup_hour_provisional_then_finalize_replaces_dot
    hour_ms = (Time.utc(2026, 8, 11, 12, 0, 0).to_f * 1000).to_i

    @db.rollup_hour(hour_ms, provisional: true, engine: "fiber",
      extra_dot: {"listener_handshake_ok" => 4})
    assert_equal 4, raw_stats_hourly(hour_ms)["dot_listener_handshake_ok"]

    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_dot: {"listener_handshake_ok" => 9})
    assert_equal 9, raw_stats_hourly(hour_ms)["dot_listener_handshake_ok"], "REPLACE, not accumulate"
  end

  def test_rollup_hour_attributes_dot_to_current_engine_only
    hour = Time.utc(2026, 8, 11, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i
    @db.insert_query(sample_row(ts: hour + 60, engine: "ractor", decision: "block_nxdomain"))
    @db.insert_query(sample_row(ts: hour + 120, engine: "fiber", decision: "block_nxdomain"))

    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_dot: {"listener_handshake_ok" => 6})

    by_engine = raw_by_engine(hour_ms).to_h { |r| [r["engine"], r] }
    assert_equal 6, by_engine["fiber"]["dot_listener_handshake_ok"]
    assert_equal 0, by_engine["ractor"]["dot_listener_handshake_ok"], "non-current engine gets 0 dot"
  end

  def test_migrates_pre_existing_stats_tables_adding_dot_columns
    path = File.join(@tmp, "pre_dot_stats.db")
    raw = SQLite3::Database.new(path)
    # A DB from the DNSSEC era: dnssec_* present, dot_* not yet.
    raw.execute(<<~SQL)
      CREATE TABLE stats_hourly (
        hour INTEGER PRIMARY KEY, total INTEGER NOT NULL DEFAULT 0,
        blocked INTEGER NOT NULL DEFAULT 0, cached INTEGER NOT NULL DEFAULT 0,
        avg_latency_ms REAL, p99_latency_ms REAL, provisional INTEGER NOT NULL DEFAULT 0,
        dnssec_secure INTEGER NOT NULL DEFAULT 0, dnssec_insecure INTEGER NOT NULL DEFAULT 0,
        dnssec_bogus INTEGER NOT NULL DEFAULT 0, dnssec_indeterminate INTEGER NOT NULL DEFAULT 0 )
    SQL
    raw.execute("INSERT INTO stats_hourly (hour, total) VALUES (?, ?)", [3_600_000, 77])
    raw.close

    db2 = DB.new(path: path, retention_days: 30)
    begin
      cols = with_raw_db_at(path) { |db| db.execute("PRAGMA table_info(stats_hourly)").map { |c| c["name"] } }
      DB::DOT_EVENTS.each { |e| assert_includes cols, "dot_#{e}" }
      row = with_raw_db_at(path) { |db| db.execute("SELECT * FROM stats_hourly WHERE hour = 3600000").first }
      assert_equal 77, row["total"], "existing row preserved"
      assert_equal 0, row["dot_listener_handshake_ok"], "backfilled to 0"
    ensure
      db2.close
    end
  end

  # Phase 5 — DoH layer-2 counters (ADR-058). Same contract as the DoT tally.

  def test_rollup_hour_writes_doh_columns_from_extra_doh
    hour_ms = (Time.utc(2026, 8, 17, 12, 0, 0).to_f * 1000).to_i
    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_doh: {"listener_handshake_ok" => 3, "listener_queries" => 21,
                  "listener_conn_refused" => 1})
    row = raw_stats_hourly(hour_ms)
    assert_equal 3, row["doh_listener_handshake_ok"]
    assert_equal 21, row["doh_listener_queries"]
    assert_equal 1, row["doh_listener_conn_refused"]
    assert_equal 0, row["doh_listener_handshake_fail"], "missing keys default to 0"
  end

  def test_rollup_hour_keeps_dot_and_doh_tallies_separate
    hour_ms = (Time.utc(2026, 8, 17, 12, 0, 0).to_f * 1000).to_i
    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_dot: {"listener_queries" => 5},
      extra_doh: {"listener_queries" => 9})
    row = raw_stats_hourly(hour_ms)
    assert_equal 5, row["dot_listener_queries"]
    assert_equal 9, row["doh_listener_queries"]
  end

  def test_rollup_hour_attributes_doh_to_current_engine_only
    hour = Time.utc(2026, 8, 17, 12, 0, 0)
    hour_ms = (hour.to_f * 1000).to_i
    @db.insert_query(sample_row(ts: hour + 60, engine: "ractor", decision: "block_nxdomain"))
    @db.insert_query(sample_row(ts: hour + 120, engine: "fiber", decision: "block_nxdomain"))
    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_doh: {"listener_handshake_ok" => 4})
    by_engine = raw_by_engine(hour_ms).to_h { |r| [r["engine"], r] }
    assert_equal 4, by_engine["fiber"]["doh_listener_handshake_ok"]
    assert_equal 0, by_engine["ractor"]["doh_listener_handshake_ok"]
  end

  # Phase 5 — ADoT counters (ADoT spec §6.5).

  def test_rollup_hour_writes_adot_columns_from_extra_adot
    hour_ms = (Time.utc(2026, 9, 25, 12, 0, 0).to_f * 1000).to_i
    @db.rollup_hour(hour_ms, provisional: false, engine: "fiber",
      extra_adot: {"sent_encrypted" => 30, "sent_cleartext" => 70, "probe_ok" => 2, "bogus" => 5})
    row = raw_stats_hourly(hour_ms)
    assert_equal 30, row["adot_sent_encrypted"]
    assert_equal 70, row["adot_sent_cleartext"]
    assert_equal 2, row["adot_probe_ok"]
    assert_equal 0, row["adot_fallback"], "missing keys default to 0"
    by_engine = raw_by_engine(hour_ms).to_h { |r| [r["engine"], r] }
    assert_equal 30, by_engine["fiber"]["adot_sent_encrypted"]
  end

  def test_migrate_adot_columns_is_idempotent
    db2 = DB.new(path: @db.path)
    cols = SQLite3::Database.new(@db.path).execute("PRAGMA table_info(stats_hourly)").map { |c| c[1] }
    DB::ADOT_EVENTS.each { |e| assert_includes cols, "adot_#{e}" }
    db2.close
  end

  def test_migrates_pre_existing_stats_tables_adding_doh_columns
    path = File.join(@tmp, "pre_doh_stats.db")
    raw = SQLite3::Database.new(path)
    raw.execute(<<~SQL)
      CREATE TABLE stats_hourly (
        hour INTEGER PRIMARY KEY, total INTEGER NOT NULL DEFAULT 0,
        blocked INTEGER NOT NULL DEFAULT 0, cached INTEGER NOT NULL DEFAULT 0,
        avg_latency_ms REAL, p99_latency_ms REAL, provisional INTEGER NOT NULL DEFAULT 0 )
    SQL
    raw.execute("INSERT INTO stats_hourly (hour, total) VALUES (?, ?)", [3_600_000, 42])
    raw.close

    db2 = DB.new(path: path, retention_days: 30)
    begin
      cols = with_raw_db_at(path) { |db| db.execute("PRAGMA table_info(stats_hourly)").map { |c| c["name"] } }
      DB::DOH_EVENTS.each { |e| assert_includes cols, "doh_#{e}" }
      row = with_raw_db_at(path) { |db| db.execute("SELECT * FROM stats_hourly WHERE hour = 3600000").first }
      assert_equal 42, row["total"], "existing row preserved"
      assert_equal 0, row["doh_listener_queries"], "backfilled to 0"
    ensure
      db2.close
    end
  end

  # Phase 3 follow-up — rollup finalize.

  def test_tick_rollups_initial_only_rolls_current
    now_ms = 7_200_000 + 123
    assert_equal [[:rollup, 7_200_000, true]], DB.tick_rollups(nil, now_ms)
  end

  def test_tick_rollups_same_hour_only_rolls_current
    cur = 7_200_000
    assert_equal [[:rollup, cur, true]], DB.tick_rollups(cur, cur + 500)
  end

  def test_tick_rollups_rollover_finalizes_prev_then_sweeps_then_current
    prev = 3_600_000
    now_ms = 7_200_000 + 50
    assert_equal(
      [[:rollup, prev, false], [:finalize_sweep], [:rollup, 7_200_000, true]],
      DB.tick_rollups(prev, now_ms)
    )
  end

  def test_finalize_stale_provisional_flips_past_keeps_current
    past = Time.utc(2026, 5, 23, 8, 0, 0)
    past_ms = (past.to_f * 1000).to_i
    cur = Time.utc(2026, 5, 23, 10, 0, 0)
    cur_ms = (cur.to_f * 1000).to_i

    @db.insert_query(sample_row(ts: past + 10, engine: "ractor", decision: "block_nxdomain"))
    @db.rollup_hour(past_ms, engine: "ractor", provisional: true)
    @db.insert_query(sample_row(ts: cur + 10, engine: "fiber", decision: "allow"))
    @db.rollup_hour(cur_ms, engine: "fiber", provisional: true)

    flipped = @db.finalize_stale_provisional(Time.utc(2026, 5, 23, 10, 30, 0))

    # 2 rows per past hour (stats_hourly + stats_hourly_by_engine).
    assert_equal 2, flipped
    assert_equal 0, raw_stats_hourly(past_ms)["provisional"], "closed hour finalized"
    assert_equal 1, raw_stats_hourly(cur_ms)["provisional"], "current hour stays provisional"
    assert_equal 0, raw_by_engine(past_ms).first["provisional"]
    assert_equal 1, raw_by_engine(cur_ms).first["provisional"]
  end

  def test_finalize_stale_provisional_preserves_aggregates
    past = Time.utc(2026, 5, 23, 8, 0, 0)
    past_ms = (past.to_f * 1000).to_i
    @db.insert_query(sample_row(ts: past + 10, decision: "block_nxdomain", cache: "hit"))
    @db.insert_query(sample_row(ts: past + 20, decision: "allow", cache: "miss"))
    @db.rollup_hour(past_ms, engine: "ractor", provisional: true)
    before = raw_stats_hourly(past_ms)

    @db.finalize_stale_provisional(Time.utc(2026, 5, 23, 10, 0, 0))
    after = raw_stats_hourly(past_ms)

    # Flip is in-place: only `provisional` changes, aggregates are untouched.
    assert_equal 0, after["provisional"]
    assert_equal before["total"], after["total"]
    assert_equal before["blocked"], after["blocked"]
    assert_equal before["cached"], after["cached"]
  end

  def test_finalize_stale_provisional_is_partition_independent
    past = Time.utc(2026, 5, 23, 8, 0, 0)
    past_ms = (past.to_f * 1000).to_i
    @db.insert_query(sample_row(ts: past + 10, decision: "block_nxdomain"))
    @db.rollup_hour(past_ms, engine: "ractor", provisional: true)
    total_before = raw_stats_hourly(past_ms)["total"]

    # Drop the partition (as retention would), then finalize: the row must be
    # flipped without being re-aggregated to zero.
    with_raw_db { |db| db.execute("DROP TABLE queries_#{past.strftime("%Y%m%d")}") }
    @db.finalize_stale_provisional(Time.utc(2026, 5, 23, 10, 0, 0))

    row = raw_stats_hourly(past_ms)
    assert_equal 0, row["provisional"]
    assert_equal total_before, row["total"], "must not zero out a dropped-partition hour"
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
      rcode: overrides.fetch(:rcode, 0),
      engine: overrides.fetch(:engine, "ractor")
    }
  end

  def raw_stats_hourly(hour_ms)
    with_raw_db { |db| db.execute("SELECT * FROM stats_hourly WHERE hour = ?", [hour_ms]).first }
  end

  def raw_by_engine(hour_ms)
    with_raw_db { |db| db.execute("SELECT * FROM stats_hourly_by_engine WHERE hour = ?", [hour_ms]) }
  end

  def raw_query_rows(table)
    with_raw_db { |db| db.execute("SELECT * FROM #{table}") }
  end

  def raw_table_info(table)
    with_raw_db { |db| db.execute("PRAGMA table_info(#{table})") }
  end

  def with_raw_db(&block)
    with_raw_db_at(@path, &block)
  end

  def with_raw_db_at(path)
    db = SQLite3::Database.new(path)
    db.results_as_hash = true
    begin
      yield db
    ensure
      db.close
    end
  end
end
