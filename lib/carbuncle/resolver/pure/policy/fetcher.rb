# frozen_string_literal: true

require "net/http"
require "uri"
require "digest"
require "json"
require "fileutils"

module Carbuncle
  module Resolver
    module Pure
      module Policy
        # Phase 1 spec §6.13 / §6.22 / Q10 / Q27.
        # Lives in Pure for testability + RBS strictness, but does perform I/O
        # (documented exception to the "pure = no I/O" rule). Net::HTTP is
        # Ractor-safe per Phase 0 S1 spike inference (resolv works, similar
        # stdlib networking should too).
        module Fetcher
          Result = Data.define(:body, :etag, :last_modified, :status)

          DEFAULT_OPEN_TIMEOUT = 5
          DEFAULT_READ_TIMEOUT = 10

          # @param url [String]
          # @param prior_etag [String, nil]
          # @param prior_last_modified [String, nil]
          # @param user_agent [String]
          # @return [Result]
          def self.fetch(url, prior_etag: nil, prior_last_modified: nil, user_agent: "carbuncle-resolver/#{Carbuncle::VERSION}")
            uri = URI(url)
            http = Net::HTTP.new(uri.host, uri.port)
            http.use_ssl = (uri.scheme == "https")
            http.verify_mode = OpenSSL::SSL::VERIFY_PEER if http.use_ssl
            http.open_timeout = DEFAULT_OPEN_TIMEOUT
            http.read_timeout = DEFAULT_READ_TIMEOUT

            req = Net::HTTP::Get.new(uri.request_uri)
            req["User-Agent"] = user_agent
            req["If-None-Match"] = prior_etag if prior_etag
            req["If-Modified-Since"] = prior_last_modified if prior_last_modified

            res = http.request(req)
            case res.code.to_i
            when 200
              Result.new(body: res.body, etag: res["ETag"], last_modified: res["Last-Modified"], status: :ok)
            when 304
              Result.new(body: nil, etag: prior_etag, last_modified: prior_last_modified, status: :not_modified)
            else
              Result.new(body: nil, etag: nil, last_modified: nil, status: :error)
            end
          rescue Net::OpenTimeout, Net::ReadTimeout, OpenSSL::SSL::SSLError, SocketError, Errno::ECONNREFUSED, Errno::EHOSTUNREACH
            Result.new(body: nil, etag: nil, last_modified: nil, status: :error)
          end
        end

        # Persistent cache of (url -> body + etag + last_modified) under
        # `policy.cache_dir`. Phase 1 spec §6.13 / §6.22 / Q37 / Q42.
        # Files: <sha256(url)>.body + <sha256(url)>.meta.json
        class FetchCache
          def initialize(cache_dir)
            @cache_dir = cache_dir
          end

          def read(url)
            return nil unless @cache_dir && Dir.exist?(@cache_dir)
            base = key(url)
            body_path = File.join(@cache_dir, "#{base}.body")
            meta_path = File.join(@cache_dir, "#{base}.meta.json")
            return nil unless File.exist?(body_path) && File.exist?(meta_path)
            meta = JSON.parse(File.read(meta_path), symbolize_names: true)
            {
              body: File.binread(body_path),
              etag: meta[:etag],
              last_modified: meta[:last_modified],
              fetched_at: meta[:fetched_at]
            }
          rescue
            nil
          end

          def write(url, body:, etag:, last_modified:, fetched_at:)
            return false unless @cache_dir
            FileUtils.mkdir_p(@cache_dir) unless Dir.exist?(@cache_dir)
            base = key(url)
            File.binwrite(File.join(@cache_dir, "#{base}.body"), body || "")
            File.write(
              File.join(@cache_dir, "#{base}.meta.json"),
              JSON.generate(etag: etag, last_modified: last_modified, fetched_at: fetched_at)
            )
            true
          rescue
            false
          end

          private

          def key(url)
            Digest::SHA256.hexdigest(url)
          end
        end
      end
    end
  end
end
