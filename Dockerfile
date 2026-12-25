# Build stage
FROM rust:slim AS builder

WORKDIR /app

# Copy the source code
COPY Cargo.toml ./
COPY vendor vendor
COPY src src

RUN set -x \
    && apt update \
    && DEBIAN_FRONTEND=noninteractive apt install -y build-essential ca-certificates pkg-config libssl-dev git --no-install-recommends \
    && apt clean autoclean -y \
    && rm -rf /var/cache/* /var/lib/apt/lists/* /var/log/* /var/tmp/* /tmp/*

# Build the release binary
RUN cargo build --release

# Runtime stage
FROM ghcr.io/studyfranco/docker-baseimages-debian:testing

RUN set -x \
    && apt update \
    && apt dist-upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt install -y ca-certificates libsqlite3-0 curl --no-install-recommends \
    && apt autopurge -yy \
    && apt clean autoclean -y \
    && rm -rf /var/cache/* /var/lib/apt/lists/* /var/log/* /var/tmp/* /tmp/* \
    && groupadd --system --gid 10001 exporter \
    && useradd --system --uid 10001 --gid exporter --no-create-home --home-dir /app --shell /usr/sbin/nologin exporter \
    && mkdir -p /app/data

WORKDIR /app

# Copy the binary and static files (kept root-owned read-only; only /app/data is writable)
COPY --from=builder /app/target/release/simply_ip_exporter /usr/local/bin/simply_ip_exporter
COPY static /app/static

RUN chown -R exporter:exporter /app/data

USER 10001:10001

# Expose API/Frontend port
EXPOSE 3002

# Default environment configuration
ENV DATABASE_URL=sqlite://data/simply_ip_exporter.db?mode=rwc
ENV RUST_LOG=info
ENV BIND_HOST=0.0.0.0
ENV PORT=3002

# Readiness, not liveness.
#
# Docker's HEALTHCHECK is what `depends_on: condition: service_healthy` waits on and what an
# orchestrator uses to take a container out of rotation, so the useful question is "can this instance
# serve a request?" rather than "is the process alive?". `/ready` proves the database answers and the
# Master identity is pinned; `/health` would answer 200 for a process that could do neither.
#
# `--start-period` covers migrations and the master pin on first boot, which run before the listener
# binds — during that window a probe failure is expected and must not count against the container.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://127.0.0.1:3002/ready || exit 1

# Define command
CMD ["simply_ip_exporter"]
