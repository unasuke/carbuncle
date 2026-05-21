# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      # Common interface that the CLI and Control Plane code depend on.
      # RactorEngine (Phase 1) and FiberEngine (Phase 3) both subclass this.
      # See design doc §5.1 for the contract.
      class Base
        def initialize(_config)
        end

        # Synchronous: block until the engine has finished tearing down.
        def start
          raise NotImplementedError
        end

        # Synchronous: signal shutdown and wait for it to complete.
        def stop
          raise NotImplementedError
        end

        # Immediate snapshot Hash. Phase 1 schema is flat counters
        # (see Phase 1 spec §6.17).
        def stats
          raise NotImplementedError
        end

        # Fire-and-forget per design doc §5.1.
        def reload_policy
          raise NotImplementedError
        end

        # Fire-and-forget per design doc §5.1.
        def flush_cache
          raise NotImplementedError
        end
      end
    end
  end
end
