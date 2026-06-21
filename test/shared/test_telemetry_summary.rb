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
      db.rollup_hour(@hour_ms, provisional: true, engine: "ractor")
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
      db.rollup_hour(@hour_ms, provisional: false, engine: "ractor")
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

  def test_by_engine_breakdown_in_summary_and_outputs
    seed do |db|
      db.insert_query(row(ts: @hour_ms + 1000, qname: "a.example.com.", qtype: 1,
        decision: "allow", cache: "hit", latency_ms: 1.0, rcode: 0, engine: "ractor"))
      db.insert_query(row(ts: @hour_ms + 2000, qname: "ads.example.com.", qtype: 1,
        decision: "block_nxdomain", cache: "miss", latency_ms: 2.0, rcode: 3, engine: "fiber"))
      db.insert_query(row(ts: @hour_ms + 3000, qname: "b.example.com.", qtype: 1,
        decision: "allow", cache: "miss", latency_ms: 3.0, rcode: 0, engine: "fiber"))
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber")
    end

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 2, top: 5)
    summary.close

    by_engine = data[:by_engine].to_h { |e| [e[:engine], e] }
    assert_equal %w[fiber ractor], by_engine.keys.sort
    assert_equal 2, by_engine["fiber"][:total]
    assert_equal 1, by_engine["fiber"][:blocked]
    assert_in_delta 50.0, by_engine["fiber"][:block_pct], 0.01
    assert_equal 1, by_engine["ractor"][:total]
    assert_equal 0, by_engine["ractor"][:blocked]
    assert_in_delta 0.0, by_engine["ractor"][:block_pct], 0.01

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(/By engine:/, out_text.string)
    assert_match(/fiber/, out_text.string)
    assert_match(/ractor/, out_text.string)

    out_json = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out_json, err: StringIO.new)
    parsed = JSON.parse(out_json.string)
    engines = parsed["by_engine"].map { |e| e["engine"] }.sort
    assert_equal %w[fiber ractor], engines
  end

  def test_by_engine_empty_when_no_rows
    seed { |_db| }
    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 3, top: 5)
    summary.close
    assert_empty data[:by_engine]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "3"], out: out_text, err: StringIO.new)
    assert_match(/By engine:\n  \(none\)/, out_text.string)
  end

  # Phase 4 — DNSSEC aggregation.

  def test_dnssec_aggregation_in_period_hourly_and_by_engine
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_dnssec: {"secure" => 12, "insecure" => 3, "bogus" => 0, "indeterminate" => 5})
    end

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 2, top: 5)
    summary.close

    # period: nested-friendly flat hash with evaluated + secure_pct.
    dn = data[:period][:dnssec]
    assert_equal 12, dn[:dnssec_secure]
    assert_equal 3, dn[:dnssec_insecure]
    assert_equal 0, dn[:dnssec_bogus]
    assert_equal 5, dn[:dnssec_indeterminate]
    assert_equal 20, dn[:dnssec_evaluated]
    assert_in_delta 60.0, dn[:dnssec_secure_pct], 0.01

    # hourly: latest bucket carries the same counts; zero-filled buckets are 0/nil.
    last = data[:hourly].last
    assert_equal 12, last[:dnssec_secure]
    assert_in_delta 60.0, last[:dnssec_secure_pct], 0.01
    assert_nil data[:hourly].first[:dnssec_secure_pct], "zero-filled hour has nil secure_pct"

    # by_engine: attributed to fiber.
    fiber = data[:by_engine].find { |e| e[:engine] == "fiber" }
    assert_equal 12, fiber[:dnssec_secure]
    assert_in_delta 60.0, fiber[:dnssec_secure_pct], 0.01
  end

  def test_dnssec_json_and_text_output
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_dnssec: {"secure" => 12, "insecure" => 3, "indeterminate" => 5})
    end

    out_json = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out_json, err: StringIO.new)
    parsed = JSON.parse(out_json.string)
    # period.dnssec is nested with unprefixed keys.
    assert_equal 12, parsed["period"]["dnssec"]["secure"]
    assert_equal 20, parsed["period"]["dnssec"]["evaluated"]
    assert_in_delta 60.0, parsed["period"]["dnssec"]["secure_pct"], 0.01
    # hourly/by_engine use flat prefixed keys.
    assert_equal 12, parsed["hourly"].last["dnssec_secure"]
    assert_in_delta 60.0, parsed["hourly"].last["dnssec_secure_pct"], 0.01
    fiber = parsed["by_engine"].find { |e| e["engine"] == "fiber" }
    assert_equal 12, fiber["dnssec_secure"]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(/DNSSEC:\s+secure 12\s+insecure 3\s+bogus 0\s+indeterminate 5\s+\(secure 60\.0%\)/, out_text.string)
    assert_match(/dnssec%/, out_text.string)
  end

  def test_dnssec_na_when_nothing_evaluated
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "ractor") # no extra_dnssec
    end

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 2, top: 5)
    summary.close
    assert_equal 0, data[:period][:dnssec][:dnssec_evaluated]
    assert_nil data[:period][:dnssec][:dnssec_secure_pct]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(/DNSSEC:\s+secure 0\s+insecure 0\s+bogus 0\s+indeterminate 0\s+\(secure n\/a\)/, out_text.string)

    out_json = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out_json, err: StringIO.new)
    parsed = JSON.parse(out_json.string)
    assert_nil parsed["period"]["dnssec"]["secure_pct"]
  end

  private

  def seed
    db = S::TelemetryDB.new(path: @path)
    yield db
    db.close
  end

  def row(ts:, qname:, qtype:, decision:, cache:, latency_ms:, rcode:, upstream: nil, engine: "ractor")
    {
      ts: ts, client: "127.0.0.1", qname: qname, qtype: qtype, decision: decision,
      upstream: upstream, cache: cache, latency_ms: latency_ms, dnssec_state: nil, rcode: rcode,
      engine: engine
    }
  end
end
