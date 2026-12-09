FROM rust:bookworm AS collector-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates protobuf-compiler make gcc autoconf automake libtool pkg-config git \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/build-ndpi.sh /tmp/build-ndpi.sh
RUN /tmp/build-ndpi.sh /usr/local
ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig

WORKDIR /usr/src/netqmon

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations

ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/src/netqmon/target \
    CARGO_TARGET_DIR="/usr/src/netqmon/target/${TARGETARCH:-local}" \
    cargo build --release --bin netqmon-collector --locked && \
    cp "/usr/src/netqmon/target/${TARGETARCH:-local}/release/netqmon-collector" /netqmon-collector


FROM node:22-bookworm-slim AS ui-builder

WORKDIR /usr/src/netqmon

RUN corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/controller-ui/package.json ./apps/controller-ui/package.json

RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile

COPY apps/controller-ui ./apps/controller-ui

RUN pnpm --filter @netqmon/controller-ui build


FROM debian:bookworm-slim

ARG NETQMON_DEMO_VERSION=1.2.0-demo
LABEL org.opencontainers.image.source=https://github.com/jarvis2f/netqmon
LABEL org.opencontainers.image.description="Netqmon Controller Demo (Read-Only, Self-Contained)"
LABEL org.opencontainers.image.version="${NETQMON_DEMO_VERSION}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates tini tzdata wget libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=collector-builder /usr/local/lib/libndpi.so.*.*.* /usr/local/lib/
COPY --from=collector-builder /usr/local/share/licenses/ndpi /usr/local/share/licenses/ndpi
RUN ldconfig

WORKDIR /app

COPY --from=collector-builder /netqmon-collector /usr/local/bin/netqmon-collector
COPY --from=collector-builder /usr/src/netqmon/migrations /app/migrations
COPY --from=ui-builder /usr/src/netqmon/apps/controller-ui/dist /app/ui
COPY deploy/demo/entrypoint.sh /usr/local/bin/netqmon-demo-entrypoint

RUN chmod +x /usr/local/bin/netqmon-collector /usr/local/bin/netqmon-demo-entrypoint

ENV NETQMON_DEMO_MODE=true
ENV NETQMON_STORAGE_BACKEND=local
ENV NETQMON_UI_ADDR=0.0.0.0:3000
ENV NETQMON_UI_DIST_DIR=/app/ui
ENV NETQMON_COLLECTOR_INTERNAL_ADDR=127.0.0.1:8091
ENV NETQMON_COLLECTOR_DATABASE_PATH=/data/netqmon-demo.db
ENV NETQMON_TRAFFIC_DATA_DIR=/data/traffic
ENV NETQMON_COLLECTOR_GEO_DIR=/data/geo
ENV NETQMON_DPI_ENABLED=false

VOLUME ["/data"]
EXPOSE 3000

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=5 \
    CMD wget -q -O - http://127.0.0.1:8091/internal/health | grep -q "ok" || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "netqmon-demo-entrypoint"]
