# frozen_string_literal: true

# For the tests that need the Knot fixture (test/support/knot/). A plain
# `rake test` skips them when it is not set up. `rake conformance:knot` exists to
# run them, so there a missing fixture is a failure: a skip would keep the CI
# job green with nothing checked.
module KnotFixture
  def knot_unavailable(reason)
    ENV["KNOT_REQUIRED"] ? flunk(reason) : skip(reason)
  end
end
