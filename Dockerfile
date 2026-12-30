# Carbuncle DNS resolver — production image.
#
# Phase 2 spec §4 deploy / Q9. Two stages:
#   - builder: full ruby + build-essential + libsqlite3-dev + libssl-dev
#     for the bundle install (several dependencies build C extensions,
#     including the openssl gem that async-http depends on).
#   - runtime: slim ruby + libsqlite3-0 only, non-root user 1000:1000,
#     bundle output copied over.
#
# Build:
#   docker build -t carbuncle-resolver:dev .
# Run with the dev config from compose/:
#   docker compose up resolver

# syntax=docker/dockerfile:1.7

ARG RUBY_IMAGE=ruby:4.0.10-slim-bookworm

# ---- Stage 1: builder --------------------------------------------------
FROM ${RUBY_IMAGE} AS builder

WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      libsqlite3-dev \
      libyaml-dev \
      libssl-dev \
      git \
 && rm -rf /var/lib/apt/lists/*

# carbuncle.gemspec shells out to `git ls-files -z`, which needs both
# the git binary AND an initialized repository to enumerate the gem's
# files. The build context arrives without .git/ (excluded via
# .dockerignore), so we synthesize one.
COPY . .
RUN git init -q && git add -A && git -c user.email=docker@build -c user.name=docker commit -q -m bootstrap

RUN bundle config set --local deployment 'true' \
 && bundle config set --local without 'development' \
 && bundle config set --local path 'vendor/bundle' \
 && bundle install --jobs 4 --retry 3

# ---- Stage 2: runtime --------------------------------------------------
FROM ${RUBY_IMAGE} AS runtime

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libsqlite3-0 \
      libyaml-0-2 \
      git \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1000 carbuncle \
 && useradd -u 1000 -g 1000 -d /var/lib/carbuncle -s /usr/sbin/nologin carbuncle \
 && mkdir -p /var/lib/carbuncle /run/carbuncle /etc/carbuncle \
 && chown -R 1000:1000 /var/lib/carbuncle /run/carbuncle

WORKDIR /app

COPY --from=builder --chown=1000:1000 /app /app

ENV BUNDLE_DEPLOYMENT=1 \
    BUNDLE_WITHOUT=development \
    BUNDLE_PATH=/app/vendor/bundle

USER 1000:1000

EXPOSE 5353/udp 5353/tcp

ENTRYPOINT ["bundle", "exec", "exe/carbuncle-resolver"]
CMD ["--config", "/etc/carbuncle/resolver.yaml"]
