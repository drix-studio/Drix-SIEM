# Builds the services. Select one with `target:` (see docker-compose.yml).

FROM node:26-slim AS web
WORKDIR /build
RUN npm install --global pnpm@12.4.1
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web ./
RUN pnpm build

FROM rust:1.94-slim-bookworm AS rust
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates crates
# Some tests and sources include the shipped configuration files.
COPY deploy/config deploy/config
COPY deploy/rules deploy/rules
# Cache mounts keep rebuilds fast. They are not part of the image, so the binaries
# have to be copied out.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked && \
    mkdir /out && cp target/release/siem-collector target/release/siem-api target/release/siem-detect /out/

# The agent, for the computers that send logs. The API offers it for download.
# Linux: static (musl) binaries that run on any distribution, built natively for
# each CPU (Docker emulates the other one). Windows: cross-compiled with MinGW.
FROM --platform=linux/amd64 rust:1.94-alpine AS agent-linux-x86_64
RUN apk add --no-cache build-base cmake perl
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY deploy/config deploy/config
COPY deploy/rules deploy/rules
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=cargo-registry-x86_64 \
    --mount=type=cache,target=/build/target,id=agent-target-x86_64 \
    cargo build --release --locked -p siem-agent && cp target/release/siem-agent /siem-agent

# Cross-compile the ARM agent on the build host instead of asking Docker to
# emulate an ARM container. This is required on ordinary x86_64 Ubuntu hosts.
FROM --platform=$BUILDPLATFORM rust:1.94-alpine AS agent-linux-aarch64
RUN apk add --no-cache build-base cmake perl
RUN apk add --no-cache aarch64-linux-musl && \
    rustup target add aarch64-unknown-linux-musl
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY deploy/config deploy/config
COPY deploy/rules deploy/rules
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=cargo-registry-aarch64 \
    --mount=type=cache,target=/build/target,id=agent-target-aarch64 \
    cargo build --release --locked -p siem-agent --target aarch64-unknown-linux-musl && \
    cp target/aarch64-unknown-linux-musl/release/siem-agent /siem-agent

FROM rust:1.94-slim-bookworm AS agent-windows
RUN apt-get update && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 cmake nasm perl \
    && rm -rf /var/lib/apt/lists/* && rustup target add x86_64-pc-windows-gnu
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY deploy/config deploy/config
COPY deploy/rules deploy/rules
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target,id=agent-target-windows \
    cargo build --release --locked -p siem-agent --target x86_64-pc-windows-gnu && \
    cp target/x86_64-pc-windows-gnu/release/siem-agent.exe /siem-agent.exe

FROM scratch AS agents
COPY --from=agent-linux-x86_64 /siem-agent /linux-x86_64/siem-agent
COPY --from=agent-linux-aarch64 /siem-agent /linux-aarch64/siem-agent
COPY --from=agent-windows /siem-agent.exe /windows-x86_64/siem-agent.exe

FROM debian:bookworm-slim AS base
# The volume mounted on /var/lib/siem inherits this ownership when first created.
RUN useradd --system --uid 10001 --no-create-home siem && \
    install -d -o siem -g siem -m 700 /var/lib/siem && \
    install -d -o siem -g siem -m 755 /srv/agent-state
USER siem

FROM base AS collector
COPY --from=rust /out/siem-collector /usr/local/bin/
ENTRYPOINT ["siem-collector"]
CMD ["run"]

FROM base AS detect
COPY --from=rust /out/siem-detect /usr/local/bin/
COPY deploy/rules /etc/siem/rules
ENTRYPOINT ["siem-detect"]
CMD ["run"]

FROM base AS api
COPY --from=rust /out/siem-api /usr/local/bin/
COPY --from=web /build/dist /srv/web
COPY --from=agents / /srv/agents
ENTRYPOINT ["siem-api"]
CMD ["run"]
