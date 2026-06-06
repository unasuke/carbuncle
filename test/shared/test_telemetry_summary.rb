# frozen_string_literal: true

require "test_helper"
require "tmpdir"
require "stringio"

class TestTelemetrySummary < Minitest::Test
  S = Carbuncle::Resolver::Shared

  def setup
    @dir = Dir.mktmpdir
    @path = File.join(@dir, "stats.db")
    @hour_ms = (Time.now.utc.to_i / 3600 * 3600) * 1000
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def test_summary_aggregates_period_and_top_blocked
    seed do |db|
      db.insert_query(row(ts: @hour_ms + 1000, qname: "ads.example.com.", qtype: 1,
        decision: "block_nxdomain", cache: "miss", latency_ms: 5.0, rcode: 3))
      db.insert_query(row(ts: @hour_ms + 2000, qname: "ads.example.com.", qtype: 28,
        decision: "block_nxdomain", cache: "miss", latency_ms: 7.0, rcode: 3))
      db.insert_query(row(ts: @hour_ms + 3000, qname: "good.example.com.", qtype: 1,
        decision: "allow", upstream: "9.9.9.9", cache: "hit", latency_ms: 12.0, rcode: 0))
      db.rollup_hour(@hour_ms, provisional: true)
    end

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 3, top: 5)
    summary.close

    period = data[:period]
    assert_equal 3, period[:total]
    assert_equal 2, period[:blocked]
    assert_equal 1, period[:cached]
    assert_in_delta 66.67, period[:block_pct], 0.01
    assert_in_delta 33.33, period[:cache_pct], 0.01
    # Weighted by total over the single populated hour == that hour's avg.
    assert_in_delta 8.0, period[:avg_latency_ms], 0.001

    # qname-only top blocked: A + AAAA for ads collapse into a count of 2.
    assert_equal [{qname: "ads.example.com.", count: 2}], data[:top_blocked]

    # Three buckets, two zero-filled and the latest carrying the data + provisional.
    assert_equal 3, data[:hourly].length
    assert_equal [0, 0, 3], data[:hourly].map { |h| h[:total] }
    assert_equal @hour_ms, data[:hourly].last[:hour_ms]
    assert data[:hourly].last[:provisional]
    refute data[:hourly].first[:provisional]

    assert_equal 1, data[:meta][:contract_version]
    assert data[:db_size][:db_bytes] > 0
  end

  def test_empty_db_does_not_crash
    seed { |_db| } # creates the schema but inserts nothing

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 6, top: 10)
    summary.close

    assert_equal 0, data[:period][:total]
    assert_nil data[:period][:block_pct]
    assert_nil data[:period][:cache_pct]
    assert_nil data[:period][:avg_latency_ms]
    assert_empty data[:top_blocked]
    assert_equal 6, data[:hourly].length
    assert(data[:hourly].all? { |h| h[:total].zero? })
  end

  def test_run_reports_missing_db
    out = StringIO.new
    err = StringIO.new
    status = S::TelemetrySummary.run(["--db", File.join(@dir, "nope.db")], out: out, err: err)
    assert_equal 2, status
    assert_match(/telemetry DB not found/, err.string)
  end

  def test_run_text_and_json
    seed do |db|
      db.insert_query(row(ts: @hour_ms + 1000, qname: "ads.example.com.", qtype: 1,
        decision: "block_nxdomain", cache: "miss", latency_ms: 5.0, rcode: 3))
      db.rollup_hour(@hour_ms, provisional: false)
    end

    out = StringIO.new
    status = S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out, err: StringIO.new)
    assert_equal 0, status
    parsed = JSON.parse(out.string)
    assert_equal 1, parsed["period"]["total"]
    assert_equal 1, parsed["top_blocked"].first["count"]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(/Period: last 2h/, out_text.string)
    assert_match(/Top blocked:/, out_text.string)
  end

  def test_parse_rejects_non_positive_hours
    assert_raises(OptionParser::ParseError) { S::TelemetrySummary.parse(["--hours", "0"], err: StringIO.new) }
    assert_raises(OptionParser::ParseError) { S::TelemetrySummary.parse(["--top", "0"], err: StringIO.new) }
  end

  private

  def seed
    db = S::TelemetryDB.new(path: @path)
    yield db
    db.close
  end

  def row(ts:, qname:, qtype:, decision:, cache:, latency_ms:, rcode:, upstream: nil)
    {
      ts: ts, client: "127.0.0.1", qname: qname, qtype: qtype, decision: decision,
      upstream: upstream, cache: cache, latency_ms: latency_ms, dnssec_state: nil, rcode: rcode
    }
  end
end
