# frozen_string_literal: true

# P1-S2: Phase 1 spec §6.7 / §6.13 / §6.15 の前提となる Ractor API の安定性確認
#
# 検証項目:
# 1. Ractor.select(*ractors) で exception/exit を受け取れるか
# 2. Ractor.receive(timeout:) のタイムアウト動作
# 3. Ractor.receive(timeout: 0) の lookahead (non-blocking peek)
require "ractor" if RUBY_VERSION.start_with?("3")

results = {}

# --- Test 1: Ractor.select で正常 exit を拾う ---
begin
  r = Ractor.new { 42 }
  picked, msg = Ractor.select(r)
  results[:select_normal_exit] = "ok (#{picked.equal?(r) ? "same ractor" : "different"} msg=#{msg.inspect})"
rescue => e
  results[:select_normal_exit] = "FAILED: #{e.class}: #{e.message}"
end

# --- Test 2: Ractor.select で例外を拾う ---
begin
  r = Ractor.new { raise "boom" }
  begin
    picked, msg = Ractor.select(r)
    results[:select_exception] = "no raise; picked=#{picked.inspect} msg=#{msg.inspect}"
  rescue Ractor::RemoteError => e
    results[:select_exception] = "ok (RemoteError raised: #{e.cause.class}: #{e.cause.message})"
  rescue => e
    results[:select_exception] = "raised #{e.class}: #{e.message}"
  end
rescue => e
  results[:select_exception] = "OUTER FAILED: #{e.class}: #{e.message}"
end

# --- Test 3: Ractor.receive(timeout:) のタイムアウト ---
begin
  r = Ractor.new do
    msg = Ractor.receive
    msg
  end
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  # 外側 Ractor で受信タイムアウトを試す: 自分宛に何も送られていない状態
  result = nil
  begin
    result = Ractor.current.respond_to?(:receive_with_timeout) ? :unknown_api : :method_missing
    # try Ractor.receive(timeout:)
    Ractor.receive(timeout: 0.1)
    result = :received_unexpected
  rescue Ractor::ClosedError => e
    result = "ClosedError: #{e.message}"
  rescue ArgumentError => e
    result = "ArgumentError (likely no timeout kwarg): #{e.message}"
  rescue NoMethodError => e
    result = "NoMethodError: #{e.message}"
  rescue => e
    result = "#{e.class}: #{e.message}"
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
  Ractor.send(r, :done)
  begin
    r.value
  rescue
    nil
  end
  results[:receive_timeout] = "elapsed=#{elapsed.round(3)}s result=#{result}"
rescue => e
  results[:receive_timeout] = "FAILED: #{e.class}: #{e.message}"
end

# --- Test 4: Ractor.receive(timeout: 0) lookahead ---
begin
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  result = begin
    Ractor.receive(timeout: 0)
    :received_unexpected
  rescue => e
    "#{e.class}: #{e.message[0..60]}"
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
  results[:receive_timeout_zero] = "elapsed=#{elapsed.round(4)}s result=#{result}"
rescue => e
  results[:receive_timeout_zero] = "FAILED: #{e.class}: #{e.message}"
end

# --- Test 5: Ractor.select with timeout (受信タイムアウト) ---
begin
  r = Ractor.new do
    Ractor.receive
    :done
  end
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  result = begin
    Ractor.select(r, timeout: 0.1)
  rescue => e
    "#{e.class}: #{e.message[0..60]}"
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
  Ractor.send(r, :go)
  begin
    r.value
  rescue
    nil
  end
  results[:select_with_timeout] = "elapsed=#{elapsed.round(3)}s result=#{result.inspect}"
rescue => e
  results[:select_with_timeout] = "FAILED: #{e.class}: #{e.message}"
end

results.each { |k, v| puts "[#{k}] #{v}" }
