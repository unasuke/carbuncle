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

  # Phase 5 — DoT layer-2 counters (ADR-051).

  def test_dot_aggregation_and_queries_per_conn
    seed do |db|
      # 40 DoT queries over 4 accepted connections -> 10 per connection, the
      # readout that tells connection reuse (ADR-049) is working. The 5000
      # non-DoT queries in `total` must not leak into that ratio.
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_total: 5000,
        extra_dot: {"listener_handshake_ok" => 4, "listener_handshake_fail" => 2,
                    "listener_queries" => 40})
    end

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 2, top: 5)
    summary.close

    dt = data[:period][:dot]
    assert_equal 4, dt[:dot_listener_handshake_ok]
    assert_equal 2, dt[:dot_listener_handshake_fail]
    assert_equal 0, dt[:dot_iterator_handshake_ok], "iterator side stays 0 without forwarding"
    assert_equal 40, dt[:dot_listener_queries]
    assert_in_delta 10.0, dt[:queries_per_dot_conn], 0.01,
      "ratio is DoT queries / DoT conns - stats_hourly.total is all transports"
    assert_equal 5000, data[:period][:total], "total still counts everything"

    assert_equal 4, data[:hourly].last[:dot_listener_handshake_ok]
    assert_nil data[:hourly].first[:queries_per_dot_conn], "zero-filled hour has no ratio"

    fiber = data[:by_engine].find { |e| e[:engine] == "fiber" }
    assert_equal 4, fiber[:dot_listener_handshake_ok]
  end

  def test_dot_json_and_text_output
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_total: 900,
        extra_dot: {"listener_handshake_ok" => 5, "listener_handshake_fail" => 1,
                    "listener_queries" => 20,
                    "iterator_handshake_ok" => 7, "iterator_all_failed" => 2})
    end

    out_json = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out_json, err: StringIO.new)
    parsed = JSON.parse(out_json.string)
    assert_equal 5, parsed["period"]["dot"]["listener_handshake_ok"]
    assert_equal 2, parsed["period"]["dot"]["iterator_all_failed"]
    assert_in_delta 4.0, parsed["period"]["dot"]["queries_per_conn"], 0.01
    assert_equal 5, parsed["hourly"].last["dot_listener_handshake_ok"]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(%r{DoT in:\s+20 queries over 5 conns \(4\.0 per conn\)\s+handshake fail 1}, out_text.string)
    assert_match(/DoT out:\s+handshake ok 7\s+fail 0\s+query fail 0\s+all failed 2/, out_text.string)
  end

  def test_dot_section_absent_when_no_dot_traffic
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "ractor")
    end
    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    refute_match(/DoT in:/, out_text.string, "no DoT line when every counter is zero")
  end

  # Phase 5 — ADoT counters (ADoT spec §6.5).

  def test_adot_encryption_rate_and_text_line
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber", extra_total: 500,
        extra_adot: {"sent_encrypted" => 25, "sent_cleartext" => 75, "handshake_ok" => 5,
                     "handshake_fail" => 40, "probe_ok" => 3, "fallback" => 1})
    end
    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 2, top: 5)
    summary.close
    ad = data[:period][:adot]
    assert_in_delta 25.0, ad[:adot_encrypted_pct], 0.01, "from the ADoT tally, not total"
    assert_in_delta 5.0, ad[:queries_per_adot_conn], 0.01
    assert_nil data[:hourly].first[:adot_encrypted_pct]
    assert_equal 25, data[:by_engine].find { |e| e[:engine] == "fiber" }[:adot_sent_encrypted]

    out_json = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out_json, err: StringIO.new)
    parsed = JSON.parse(out_json.string)
    assert_in_delta 25.0, parsed["period"]["adot"]["encrypted_pct"], 0.01
    assert_equal 25, parsed["hourly"].last["adot_sent_encrypted"]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(%r{ADoT:\s+encrypted 25 / cleartext 75 \(25\.0%\)  handshakes 5 ok / 40 fail  new 3  fallback 1  5\.0 q/conn}, out_text.string)
  end

  def test_no_adot_line_when_every_counter_is_zero
    seed { |db| db.rollup_hour(@hour_ms, provisional: false, engine: "fiber", extra_total: 5) }
    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    refute_match(/ADoT:/, out_text.string)
  end

  # Phase 5 — DoH counters (ADR-058).

  def test_doh_aggregation_and_queries_per_conn
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_total: 900,
        extra_dot: {"listener_handshake_ok" => 2, "listener_queries" => 8},
        extra_doh: {"listener_handshake_ok" => 3, "listener_queries" => 30,
                    "listener_conn_refused" => 2})
    end

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 2, top: 5)
    summary.close

    dh = data[:period][:doh]
    assert_equal 3, dh[:doh_listener_handshake_ok]
    assert_equal 30, dh[:doh_listener_queries]
    assert_equal 2, dh[:doh_listener_conn_refused]
    assert_in_delta 10.0, dh[:queries_per_doh_conn], 0.01
    # The DoT tally must not leak into the DoH ratio or vice versa.
    assert_in_delta 4.0, data[:period][:dot][:queries_per_dot_conn], 0.01

    assert_equal 3, data[:hourly].last[:doh_listener_handshake_ok]
    assert_nil data[:hourly].first[:queries_per_doh_conn]

    fiber = data[:by_engine].find { |e| e[:engine] == "fiber" }
    assert_equal 3, fiber[:doh_listener_handshake_ok]
  end

  def test_doh_json_and_text_output
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_doh: {"listener_handshake_ok" => 5, "listener_queries" => 20,
                    "listener_handshake_fail" => 1, "listener_conn_refused" => 3})
    end

    out_json = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2", "--json"], out: out_json, err: StringIO.new)
    parsed = JSON.parse(out_json.string)
    assert_equal 5, parsed["period"]["doh"]["listener_handshake_ok"]
    assert_in_delta 4.0, parsed["period"]["doh"]["queries_per_conn"], 0.01
    assert_equal 20, parsed["hourly"].last["doh_listener_queries"]

    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(%r{DoH in:\s+20 queries over 5 conns \(4\.0 per conn\)\s+handshake fail 1\s+REFUSED 3}, out_text.string)
  end

  def test_doh_section_absent_when_no_doh_traffic
    seed do |db|
      db.rollup_hour(@hour_ms, provisional: false, engine: "fiber",
        extra_dot: {"listener_handshake_ok" => 1, "listener_queries" => 1})
    end
    out_text = StringIO.new
    S::TelemetrySummary.run(["--db", @path, "--hours", "2"], out: out_text, err: StringIO.new)
    assert_match(/DoT in:/, out_text.string)
    refute_match(/DoH in:/, out_text.string, "no DoH line when every counter is zero")
  end

  # Rows written before TelemetryDB bound qname as TEXT hold it as a BLOB.
  # GROUP BY keeps a BLOB apart from a TEXT of the same bytes, so without the
  # CAST the one blocked name would be listed twice.
  def test_top_blocked_counts_legacy_blob_qnames_with_text_ones
    seed do |db|
      db.insert_query(row(ts: @hour_ms + 1000, qname: "ads.example.com.", qtype: 1,
        decision: "block_nxdomain", cache: "miss", latency_ms: 1.0, rcode: 3))
    end
    table = Time.at(@hour_ms / 1000).utc.strftime("queries_%Y%m%d")
    raw = SQLite3::Database.new(@path)
    raw.execute(
      "INSERT INTO #{table} (ts, client, qname, qtype, decision, upstream, cache, latency_ms, dnssec_state, rcode, engine) " \
        "VALUES (?, ?, ?, 1, 'block_nxdomain', NULL, 'miss', 1.0, NULL, 3, 'ractor')",
      [@hour_ms + 2000, "127.0.0.1".b, "ads.example.com.".b]
    )
    assert_equal [["blob"]], raw.execute("SELECT typeof(qname) FROM #{table} WHERE ts = ?", [@hour_ms + 2000]), "the legacy row is a BLOB"
    raw.close

    summary = S::TelemetrySummary.new(path: @path)
    data = summary.summary(hours: 3, top: 5)
    summary.close

    assert_equal [{qname: "ads.example.com.", count: 2}], data[:top_blocked]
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
