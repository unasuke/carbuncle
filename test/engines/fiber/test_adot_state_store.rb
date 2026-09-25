# frozen_string_literal: true

require "test_helper"
require "tmpdir"
require "json"
require "minitest/mock"

# Engines::Fiber::AdotStateStore (ADoT spec §4.3 / §7.1).
class TestFiberAdotStateStore < Minitest::Test
  A = Carbuncle::Resolver::Pure::Adot
  F = Carbuncle::Resolver::Engines::Fiber

  def setup
    @dir = Dir.mktmpdir
    @path = File.join(@dir, "adot-state.json")
    @logs = []
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def store(max_servers: 10)
    F::AdotStateStore.new(path: @path, max_servers: max_servers, log: ->(level, event, **payload) { @logs << [level, event, payload] })
  end

  def entries
    [
      ["192.0.2.1", A::Record.new(status: :fail, initiated: 1, completed: 2, last_response: nil)],
      ["2001:db8::53", A::Record.new(status: :success, initiated: 3, completed: 4, last_response: 5)],
      ["192.0.2.2", A::Record.new(status: :timeout, initiated: 6, completed: 7, last_response: nil)]
    ]
  end

  def test_round_trip_keeps_lru_order
    assert store.save(entries)
    assert_equal entries, store.load
    assert_empty @logs
  end

  def test_records_without_status_are_not_written
    store.save(entries + [["192.0.2.9", A::EMPTY.with(initiated: 9)]])
    assert_equal entries, store.load
  end

  def test_missing_file_is_empty_and_silent
    assert_equal [], store.load
    assert_empty @logs
  end

  def test_corrupt_json_is_empty_with_warning
    File.write(@path, "{not json")
    assert_equal [], store.load
    assert_equal [:warn, "iterator.adot_state_load_failed"], @logs.first.first(2)
    assert_equal @path, @logs.first[2][:path]
    assert_match(/JSON::ParserError/, @logs.first[2][:reason])
  end

  def test_unknown_version_is_empty_with_warning
    File.write(@path, JSON.generate({"version" => 2, "servers" => {}}))
    assert_equal [], store.load
    assert_equal "iterator.adot_state_load_failed", @logs.first[1]
  end

  def test_bad_entries_are_dropped_individually
    File.write(@path, JSON.generate({"version" => 1, "servers" => {
      "192.0.2.1" => {"dot" => {"status" => "success", "initiated" => 1, "completed" => 2, "last_response" => 3}},
      "not-an-ip" => {"dot" => {"status" => "success", "initiated" => 1, "completed" => 2, "last_response" => 3}},
      "192.0.2.2" => {"dot" => {"status" => "maybe", "initiated" => 1, "completed" => 2, "last_response" => 3}},
      "192.0.2.3" => {"dot" => {"status" => "fail", "initiated" => "1", "completed" => 2, "last_response" => nil}},
      "192.0.2.4" => {"doq" => {}}
    }}))
    loaded = store.load
    assert_equal ["192.0.2.1"], loaded.map(&:first)
    assert_empty @logs
  end

  def test_keeps_only_the_newest_max_servers
    store.save(entries)
    assert_equal entries.last(2), store(max_servers: 2).load
  end

  def test_write_is_atomic
    store.save(entries)
    before = File.read(@path)
    failing = store
    File.stub(:rename, ->(*) { raise Errno::EXDEV }) do
      refute failing.save(entries.first(1))
    end
    assert_equal before, File.read(@path), "a failed save must leave the previous file intact"
    assert_equal "iterator.adot_state_save_failed", @logs.last[1]
  end

  def test_unwritable_directory_warns
    s = F::AdotStateStore.new(path: File.join(@dir, "missing", "adot.json"), max_servers: 10,
      log: ->(level, event, **payload) { @logs << [level, event, payload] })
    refute s.save(entries)
    assert_equal [:warn, "iterator.adot_state_save_failed"], @logs.last.first(2)
  end
end
