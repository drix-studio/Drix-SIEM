# Builds both services. Select one with `target:` (see docker-compose.yml).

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
# Cache mounts keep rebuilds fast. They are not part of the image, so the binaries
# have to be copied out.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked && \
    mkdir /out && cp target/release/siem-collector target/release/siem-api /out/

FROM debian:bookworm-slim AS base
# The volume mounted on /var/lib/siem inherits this ownership when first created.
RUN useradd --system --uid 10001 --no-create-home siem && \
    install -d -o siem -g siem -m 700 /var/lib/siem
USER siem

FROM base AS collector
COPY --from=rust /out/siem-collector /usr/local/bin/
ENTRYPOINT ["siem-collector"]
CMD ["run"]

FROM base AS api
COPY --from=rust /out/siem-api /usr/local/bin/
COPY --from=web /build/dist /srv/web
ENTRYPOINT ["siem-api"]
CMD ["run"]
