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

    module Engines
      module Ractor
      end
    end
  end
end

require_relative "carbuncle/resolver/shared/limits"
require_relative "carbuncle/resolver/shared/json_logger"
require_relative "carbuncle/resolver/shared/contract"
require_relative "carbuncle/resolver/shared/telemetry_db"
require_relative "carbuncle/resolver/shared/telemetry_summary"
require_relative "carbuncle/resolver/shared/telemetry_writer"
require_relative "carbuncle/resolver/pure/wire/message"
require_relative "carbuncle/resolver/pure/wire/edns"
require_relative "carbuncle/resolver/pure/wire/dnssec_rr"
require_relative "carbuncle/resolver/pure/wire/codec"
require_relative "carbuncle/resolver/pure/cache/entry"
require_relative "carbuncle/resolver/pure/cache/lru"
require_relative "carbuncle/resolver/pure/cache/delegation"
require_relative "carbuncle/resolver/pure/policy/loader"
require_relative "carbuncle/resolver/pure/policy/matcher"
require_relative "carbuncle/resolver/pure/policy/fetcher"
require_relative "carbuncle/resolver/pure/iterative/delegation"
require_relative "carbuncle/resolver/pure/iterative/state_machine"
require_relative "carbuncle/resolver/reference/sync_driver"
require_relative "carbuncle/resolver/reference/cli"
require_relative "carbuncle/resolver/reference/resolve_cli"
require_relative "carbuncle/resolver/engines/base"
require_relative "carbuncle/resolver/engines/ractor/messages"
require_relative "carbuncle/resolver/engines/ractor/token_bucket"
require_relative "carbuncle/resolver/engines/ractor/telemetry_ractor"
require_relative "carbuncle/resolver/engines/ractor/fetch_limiter"
require_relative "carbuncle/resolver/engines/ractor/worker_local_cache"
require_relative "carbuncle/resolver/engines/ractor/cache_ractor"
require_relative "carbuncle/resolver/engines/ractor/policy_gate_ractor"
require_relative "carbuncle/resolver/engines/ractor/validator_pool"
require_relative "carbuncle/resolver/engines/ractor/iterator"
require_relative "carbuncle/resolver/engines/ractor/listener"
require_relative "carbuncle/resolver/engines/ractor/supervisor"
require_relative "carbuncle/resolver/engines/ractor/control_plane_ractor"
require_relative "carbuncle/resolver/engines/ractor/engine"
require_relative "carbuncle/resolver/shared/config"
