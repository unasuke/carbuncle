# frozen_string_literal: true

require_relative "carbuncle/version"
require "carbuncle/carbuncle"

module Carbuncle
  class Error < StandardError; end

  module Resolver
    module Pure
      module Wire
      end

      module Iterative
      end

      module Policy
      end

      module Cache
      end
    end

    module Shared
    end

    module Reference
    end
  end
end

require_relative "carbuncle/resolver/shared/limits"
require_relative "carbuncle/resolver/shared/json_logger"
require_relative "carbuncle/resolver/pure/wire/message"
require_relative "carbuncle/resolver/pure/wire/edns"
require_relative "carbuncle/resolver/pure/wire/dnssec_rr"
require_relative "carbuncle/resolver/pure/wire/codec"
require_relative "carbuncle/resolver/pure/cache/entry"
require_relative "carbuncle/resolver/pure/cache/lru"
require_relative "carbuncle/resolver/pure/policy/loader"
require_relative "carbuncle/resolver/pure/policy/matcher"
require_relative "carbuncle/resolver/pure/iterative/delegation"
require_relative "carbuncle/resolver/pure/iterative/state_machine"
require_relative "carbuncle/resolver/reference/sync_driver"
require_relative "carbuncle/resolver/reference/cli"
