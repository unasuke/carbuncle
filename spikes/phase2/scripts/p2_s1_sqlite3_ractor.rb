# frozen_string_literal: true

# P2-S1: sqlite3 gem の Ractor 互換性を Phase 2 着手前に検証する。
# Phase 0 S3 (`spikes/ractor_compat/scripts/sqlite3.rb`) の続編で、
# Phase 2 spec §6.1 の TelemetryDB 設計が前提とする観点を網羅する。
#
# 観点:
#   1. single Ractor で in-memory DB を open/insert/select できるか
#   2. single Ractor で file DB を open/insert/select できるか (Phase 2 想定)
#   3. WAL モードで multiple Ractor が同じファイルを R/W できるか
#   4. SQLite3::Database を Ractor 間で渡せるか (isolation エラーが出るか)
#   5. long-lived Ractor で multiple insert を継続できるか
#   6. Phase 2 spec §6.1 の PRAGMAS + CREATE TABLE IF NOT EXISTS + INDEX を実行できるか
#
# 実行: bundle exec ruby spikes/phase2/scripts/p2_s1_sqlite3_ractor.rb

require "sqlite3"
require "tmpdir"
require "fileutils"

def step(label)
  puts "\n## #{label}"
  yield
rescue => e
  puts "  FAILED: #{e.class}: #{e.message}"
  puts "  backtrace:\n    #{e.backtrace.first(5).join("\n    ")}"
end

puts "ruby version: #{RUBY_VERSION} #{RUBY_PLATFORM}"
puts "sqlite3 gem version: #{SQLite3::VERSION}"
puts "sqlite library version: #{SQLite3::SQLITE_VERSION}"

# --- 1. single Ractor, in-memory ----------------------------------------
step "1. in-memory DB inside a Ractor" do
  r = Ractor.new do
    db = SQLite3::Database.new(":memory:")
    db.execute("CREATE TABLE t (k TEXT PRIMARY KEY, v INTEGER)")
    db.execute("INSERT INTO t VALUES (?, ?)", ["a", 1])
    rows = db.execute("SELECT k, v FROM t")
    db.close
    rows
  end
  puts "  rows: #{r.value.inspect}"
end

# --- 2. single Ractor, file DB ------------------------------------------
tmp = Dir.mktmpdir("p2_s1")
path1 = File.join(tmp, "single.db")

step "2. file DB inside a Ractor (#{path1})" do
  r = Ractor.new(path1) do |p|
    db = SQLite3::Database.new(p)
    db.execute("CREATE TABLE q (id INTEGER PRIMARY KEY, qname TEXT, qtype INTEGER)")
    db.execute("INSERT INTO q (qname, qtype) VALUES (?, ?)", ["example.com", 1])
    db.execute("INSERT INTO q (qname, qtype) VALUES (?, ?)", ["example.org", 28])
    count = db.execute("SELECT COUNT(*) FROM q").first.first
    db.close
    count
  end
  puts "  inserted rows: #{r.value}"
  puts "  file size: #{File.size(path1)} bytes"
end

# --- 3. WAL mode, multiple Ractors R/W ----------------------------------
path3 = File.join(tmp, "wal.db")
# bootstrap the schema from the main thread
SQLite3::Database.new(path3) do |db|
  db.execute("PRAGMA journal_mode = WAL")
  db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, ractor TEXT, n INTEGER)")
end

step "3. WAL mode, 4 writer Ractors + 1 reader Ractor (#{path3})" do
  writers = 4.times.map do |i|
    Ractor.new(path3, i) do |p, idx|
      db = SQLite3::Database.new(p)
      db.execute("PRAGMA journal_mode = WAL")
      db.execute("PRAGMA synchronous = NORMAL")
      n_written = 0
      50.times do |j|
        db.execute("INSERT INTO events (ractor, n) VALUES (?, ?)", ["w#{idx}", j])
        n_written += 1
      end
      db.close
      [idx, n_written]
    end
  end
  writer_results = writers.map(&:value)
  puts "  writer Ractors: #{writer_results.inspect}"

  reader = Ractor.new(path3) do |p|
    db = SQLite3::Database.new(p)
    total = db.execute("SELECT COUNT(*) FROM events").first.first
    per_ractor = db.execute("SELECT ractor, COUNT(*) FROM events GROUP BY ractor").to_a
    db.close
    [total, per_ractor]
  end
  total, per_ractor = reader.value
  puts "  total rows: #{total}"
  puts "  per-ractor: #{per_ractor.inspect}"
end

# --- 4. share SQLite3::Database across Ractors (expected: blow up) ------
step "4. share SQLite3::Database handle across Ractors (isolation test)" do
  db_outside = SQLite3::Database.new(":memory:")
  begin
    r = Ractor.new(db_outside) do |db|
      db.execute("SELECT 1").first
    end
    val = r.value
    puts "  (unexpected) shared OK: #{val.inspect}"
  rescue => e
    puts "  (expected) isolation enforced: #{e.class}: #{e.message}"
  ensure
    db_outside.close
  end
end

# --- 5. long-lived Ractor, drip-feed inserts via message passing --------
path5 = File.join(tmp, "longlived.db")
SQLite3::Database.new(path5) do |db|
  db.execute("PRAGMA journal_mode = WAL")
  db.execute("CREATE TABLE drip (ts INTEGER, payload TEXT)")
end

step "5. long-lived Telemetry-Ractor-style writer, 200 inserts via #<<" do
  writer = Ractor.new(path5) do |p|
    db = SQLite3::Database.new(p)
    db.execute("PRAGMA journal_mode = WAL")
    n = 0
    loop do
      msg = Ractor.receive
      case msg
      when [:stop]
        result = db.execute("SELECT COUNT(*) FROM drip").first.first
        db.close
        Ractor.yield result
        break
      else
        ts, payload = msg
        db.execute("INSERT INTO drip (ts, payload) VALUES (?, ?)", [ts, payload])
        n += 1
      end
    end
    n
  end
  200.times do |i|
    writer << [Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond), "msg-#{i}"]
  end
  writer << [:stop]
  count = writer.take
  final_n = writer.value
  puts "  rows visible from same Ractor before close: #{count}"
  puts "  insert count returned from Ractor: #{final_n}"
end

# --- 6. Phase 2 spec §6.1 PRAGMAS + partition + index pattern -----------
path6 = File.join(tmp, "phase2_schema.db")

step "6. Phase 2 §6.1 PRAGMAS + partition + index (idempotent CREATE TABLE)" do
  r = Ractor.new(path6) do |p|
    db = SQLite3::Database.new(p)
    pragmas = [
      "PRAGMA journal_mode = WAL",
      "PRAGMA synchronous = NORMAL",
      "PRAGMA cache_size = -64000",
      "PRAGMA mmap_size = 268435456",
      "PRAGMA temp_store = MEMORY"
    ]
    pragmas.each { |sql| db.execute(sql) }

    # contract v1 meta
    db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", ["contract_version", "1"])

    # partition (queries_YYYYMMDD)
    table = "queries_20260523"
    db.execute(<<~SQL)
      CREATE TABLE IF NOT EXISTS #{table} (
        ts INTEGER NOT NULL,
        client TEXT NOT NULL,
        qname TEXT NOT NULL,
        qtype INTEGER NOT NULL,
        decision TEXT NOT NULL,
        upstream TEXT,
        cache TEXT NOT NULL,
        latency_ms REAL NOT NULL,
        dnssec_state TEXT,
        rcode INTEGER NOT NULL
      )
    SQL
    db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_ts ON #{table}(ts DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_decision ON #{table}(decision, ts DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_qname ON #{table}(qname)")

    # idempotency probe — second invocation must not raise
    db.execute("CREATE TABLE IF NOT EXISTS #{table} (ts INTEGER)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_ts ON #{table}(ts DESC)")

    # sample insert
    db.execute(<<~SQL, [1716_500_000_000, "192.168.1.10", "ads.example.com", 1, "block_nx", nil, "miss", 0.42, nil, 3])
      INSERT INTO #{table} (ts, client, qname, qtype, decision, upstream, cache, latency_ms, dnssec_state, rcode)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    SQL

    contract = db.execute("SELECT value FROM meta WHERE key = 'contract_version'").first.first
    pagect = db.execute("SELECT COUNT(*) FROM #{table}").first.first
    pragma_journal = db.execute("PRAGMA journal_mode").first.first
    db.close
    {contract: contract, rows: pagect, journal_mode: pragma_journal}
  end
  puts "  result: #{r.value.inspect}"
  wal_present = File.exist?("#{path6}-wal") ? "yes" : "no"
  puts "  -wal sidecar present: #{wal_present}"
end

# --- 7. Fallback A: SQLite handle inside main thread, fed from a Ractor -
# Tests 1-6 establish that sqlite3 2.9.4 marks open_v2 as Ractor-unsafe.
# Try the simplest fallback first: the writer Thread lives on the main
# Ractor (the main thread) and other Ractors push messages to it through
# a relay Ractor whose only job is Ractor.receive -> queue.push.
path7 = File.join(tmp, "fallback_main_thread.db")

step "7. fallback A: SQLite on main thread, fed via Ractor relay" do
  queue = Queue.new
  writer_t = Thread.new(path7, queue) do |p, q|
    db = SQLite3::Database.new(p)
    db.execute("PRAGMA journal_mode = WAL")
    db.execute("CREATE TABLE drip (ts INTEGER, payload TEXT)")
    n = 0
    loop do
      msg = q.pop
      break if msg == :stop
      ts, payload = msg
      db.execute("INSERT INTO drip (ts, payload) VALUES (?, ?)", [ts, payload])
      n += 1
    end
    rows = db.execute("SELECT COUNT(*) FROM drip").first.first
    db.close
    [n, rows]
  end

  # Relay: a peer Ractor representing the Iterator/Listener sending a row
  # to the central Telemetry. The relay Ractor itself just bounces the
  # message back to the main Ractor via `<<` (`Ractor.current << msg`
  # would be inside a single Ractor; we need to send to a different
  # Ractor). The main thread reads with `Ractor.receive` only inside the
  # main Ractor — we cannot do that from a worker Thread, so the relay
  # sends to a per-test "main" sink Ractor that immediately pushes to
  # the Queue. But the Queue is on the main thread and not shareable,
  # so the sink Ractor cannot touch it... which proves the fallback A
  # only works if Telemetry is itself a Thread, not a Ractor.
  # Verify the simpler claim: a plain Thread + Queue + main-thread Ractors
  # talking through Thread-local channels is workable.

  # Step 7a: send rows from the main thread (representing the Listener
  # whose ResolveReply has just arrived) directly into the queue.
  200.times do |i|
    queue << [Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond), "ev-#{i}"]
  end
  queue << :stop
  written, rows_in_db = writer_t.value
  puts "  (7a) inserts written by Thread: #{written}"
  puts "  (7a) rows visible after close:  #{rows_in_db}"
end

# --- 8. Fallback B: SQLite inside a Thread inside a Ractor --------------
# Phase 2 spec §6.1 actually wants the Telemetry Ractor to own the DB.
# Since Ractor.unsafe is checked on the *calling* Ractor (not the
# calling Thread), even a Thread.new started inside a Ractor will be in
# the same Ractor and will also fail open_v2. Confirm this for the
# record — if it does fail, the Telemetry Ractor cannot directly own
# SQLite even via an internal Thread.
path8 = File.join(tmp, "fallback_thread_in_ractor.db")

step "8. fallback B: SQLite inside Thread.new inside a Ractor" do
  r = Ractor.new(path8) do |p|
    err = nil
    t = Thread.new do
      SQLite3::Database.new(p)
    rescue => e
      err = "#{e.class}: #{e.message}"
    end
    t.join
    err || "no error — Thread.new from inside a Ractor CAN open SQLite"
  end
  puts "  result: #{r.value}"
end

# --- 9. Fallback C: ALL Telemetry on the main Ractor (no Ractor) --------
# Last resort: make TelemetryRactor a plain class on the main thread,
# orchestrated by a worker Thread, and have other Ractors send rows
# through a per-Ractor incoming Ractor whose value is drained by main.
# This is the design that should work given test 8's outcome.
path9 = File.join(tmp, "main_only.db")

step "9. fallback C: receiver Ractor + main-Ractor Thread (200 inserts)" do
  receiver = Ractor.new do
    rows = []
    loop do
      msg = Ractor.receive
      break if msg == :stop
      rows << msg
    end
    rows
  end

  # producer ractors push rows to the receiver
  producers = 4.times.map do |i|
    Ractor.new(receiver, i) do |rcv, idx|
      50.times do |j|
        rcv << [Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond), "p#{idx}-#{j}"]
      end
      :done
    end
  end
  producers.each(&:value)

  receiver << :stop
  rows = receiver.value

  # main thread writes to SQLite from the rows it received via Ractor#value
  db = SQLite3::Database.new(path9)
  db.execute("PRAGMA journal_mode = WAL")
  db.execute("CREATE TABLE drip (ts INTEGER, payload TEXT)")
  rows.each do |(ts, payload)|
    db.execute("INSERT INTO drip (ts, payload) VALUES (?, ?)", [ts, payload])
  end
  count = db.execute("SELECT COUNT(*) FROM drip").first.first
  db.close
  puts "  total rows produced: #{rows.length}, written to SQLite: #{count}"
end

FileUtils.rm_rf(tmp)
puts "\n## done"
