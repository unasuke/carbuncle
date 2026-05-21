# frozen_string_literal: true

require "test_helper"

class TestCarbuncle < Minitest::Test
  def test_that_it_has_a_version_number
    refute_nil ::Carbuncle::VERSION
  end

  def test_resolver_namespace_is_defined
    assert defined?(Carbuncle::Resolver::Pure::Wire)
    assert defined?(Carbuncle::Resolver::Pure::Iterative)
    assert defined?(Carbuncle::Resolver::Pure::Policy)
    assert defined?(Carbuncle::Resolver::Pure::Cache)
    assert defined?(Carbuncle::Resolver::Shared::LIMITS_V0)
    assert defined?(Carbuncle::Resolver::Reference::SyncDriver)
  end
end
