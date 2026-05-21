# frozen_string_literal: true

# S3: sqlite3 gem を Ractor 内で open + write できるか
begin
  require "sqlite3"
rescue LoadError => e
  warn "sqlite3 gem not installed; skipping S3: #{e.message}"
  exit 0
end

begin
  r = Ractor.new do
    db = SQLite3::Database.new(":memory:")
    db.execute("CREATE TABLE t (k TEXT PRIMARY KEY, v INTEGER)")
    db.execute("INSERT INTO t VALUES (?, ?)", ["a", 1])
    rows = db.execute("SELECT k, v FROM t")
    db.close
    rows
  end
  val = r.respond_to?(:value) ? r.value : r.take
  puts "[ractor] rows: #{val.inspect}"
rescue => e
  puts "[ractor] FAILED: #{e.class}: #{e.message}"
end
