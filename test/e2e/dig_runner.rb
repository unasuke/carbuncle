# frozen_string_literal: true

# Orchestrates the Phase 0 §2.3 E2E flow:
#   1. start the SmartDriverHarness stub authoritative tree (ephemeral ports)
#   2. start its SmartDriver (a SyncDriver) in-process (no exe) with that root hint
#   3. shell out to `dig` for each test query
#   4. assert the rcode / answers match expectations
#   5. tear down everything
#
# Run with `bundle exec rake e2e:dig`. Requires `dig` on PATH; missing dig
# fails the task with a clear message per spec §2.3.
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../support", __dir__)
require "smart_driver"
require "open3"
require "stringio"

module E2EDigRunner
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared

  EXAMPLE_IP = SmartDriverHarness::EXAMPLE_IP
  ALLOW_IP = "198.51.100.7"

  CASES = [
    {desc: "example.com A → IP", qname: "example.com", qtype: "A", expect_rcode: "NOERROR", expect_substring: EXAMPLE_IP},
    {desc: "example.com A +tcp → IP", qname: "example.com", qtype: "A", dig_opts: %w[+tcp], expect_rcode: "NOERROR", expect_substring: EXAMPLE_IP},
    {desc: "nonexistent → NXDOMAIN", qname: "nonexistent.example.com", qtype: "A", expect_rcode: "NXDOMAIN"},
    {desc: "blocked → NXDOMAIN (block_mode nxdomain)", qname: "blocked.example.com", qtype: "A", expect_rcode: "NXDOMAIN"},
    {desc: "allow precedence (ADR-009)", qname: "allow.example.com", qtype: "A", expect_rcode: "NOERROR", expect_substring: ALLOW_IP}
  ].freeze

  module_function

  def run!
    unless system("which dig > /dev/null 2>&1")
      abort "rake e2e:dig: dig: command not found (install dnsutils / bind-tools)"
    end

    stub = SmartDriverHarness.build_stub
    stub.start
    log = StringIO.new
    driver = SmartDriverHarness.build_driver(
      stub: stub, policy: build_policy, logger: S::JsonLogger.new(io: log, level: :warn)
    )
    thread = Thread.new { driver.start }
    100.times {
      break if driver.listen_port && driver.listen_port > 0
      sleep 0.01
    }
    sleep 0.05
    port = driver.listen_port

    failures = []
    begin
      CASES.each do |c|
        dig_args = ["@127.0.0.1", "-p", port.to_s, c[:qname], c[:qtype]]
        dig_args.concat(c[:dig_opts]) if c[:dig_opts]
        cmd = ["dig", *dig_args]
        out, _err, status = Open3.capture3(*cmd)
        unless status.success?
          failures << "[#{c[:desc]}] dig exited #{status.exitstatus}"
          next
        end
        unless out.include?("status: #{c[:expect_rcode]}")
          failures << "[#{c[:desc]}] expected #{c[:expect_rcode]}, dig output:\n#{out}"
          next
        end
        if c[:expect_substring] && !out.include?(c[:expect_substring])
          failures << "[#{c[:desc]}] expected substring #{c[:expect_substring].inspect}, dig output:\n#{out}"
        else
          puts "  ok #{c[:desc]}"
        end
      end
    ensure
      driver.stop
      begin
        thread.join(2)
      rescue
        nil
      end
      stub.stop
    end

    if failures.empty?
      puts "e2e:dig: #{CASES.length} cases passed"
    else
      abort "e2e:dig: #{failures.length} failures\n#{failures.join("\n")}\nresolver log:\n#{log.string}"
    end
  end

  def build_policy
    fixtures = File.expand_path("../support/fixtures", __dir__)
    P.load(
      sources: [{type: :plain, path: "#{fixtures}/blocklist.txt"}],
      allowlist: {path: "#{fixtures}/allowlist.txt"},
      block_mode: :nxdomain
    )
  end
end
