# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("support", __dir__)
require "carbuncle"
require "wire_builder"

require "minitest/autorun"
