# frozen_string_literal: true

require "test_helper"
require "tempfile"

# Reference::CLI.load_root_hints must accept both root-hints column layouts:
# the IANA named.root format ("NAME TTL TYPE RDATA", no class) and the longer
# "NAME TTL CLASS TYPE RDATA" used by the Phase 0 test fixture. The IANA file
# omits the class, so a class-assuming parser silently yields zero candidates
# (which surfaces in the field as SERVFAIL with a ~3ms query time).
class TestCliRootHints < Minitest::Test
  CLI = Carbuncle::Resolver::Reference::CLI

  IANA_FORMAT = <<~ROOT
    ;       This file holds the information on root name servers
    ;       last update:     January 11, 2023
    ;
    .                        3600000      NS    A.ROOT-SERVERS.NET.
    A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
    A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30
    .                        3600000      NS    B.ROOT-SERVERS.NET.
    B.ROOT-SERVERS.NET.      3600000      A     199.9.14.201
  ROOT

  FIXTURE_FORMAT = <<~ROOT
    ; class column + Phase 0 "; port N" glue extension
    .                        3600  IN  NS    a.root-servers.test.
    a.root-servers.test.     3600  IN  A     127.0.0.1
    ; port 5300
  ROOT

  def test_parses_iana_named_root_without_class_column
    candidates = with_file(IANA_FORMAT) { |path| CLI.load_root_hints(path) }

    # A. (A + AAAA glue) and B. (A glue) => 3 candidates.
    assert_equal 3, candidates.length
    addrs = candidates.map { |c| c.addr.ip.to_s }
    assert_includes addrs, "198.41.0.4"
    assert_includes addrs, "199.9.14.201"
    assert_includes addrs, "2001:503:ba3e::2:30"
    assert(candidates.all? { |c| c.addr.port == 53 })
    assert(candidates.all? { |c| c.name.end_with?(".") })
  end

  def test_parses_class_column_and_port_extension
    candidates = with_file(FIXTURE_FORMAT) { |path| CLI.load_root_hints(path) }

    assert_equal 1, candidates.length
    c = candidates.first
    assert_equal "a.root-servers.test.", c.name
    assert_equal "127.0.0.1", c.addr.ip.to_s
    assert_equal 5300, c.addr.port, "the '; port N' comment must attach to the preceding glue"
  end

  private

  def with_file(content)
    Tempfile.create("named.root") do |f|
      f.write(content)
      f.flush
      yield f.path
    end
  end
end
