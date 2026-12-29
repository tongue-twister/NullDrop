# Multi-stage build for the NullDrop single binary (CLI + blind relay + embedded web client).
# Compatible with docker-compose.yml (read_only: true, rw /data volume).

FROM rust:1.100.1-bookworm AS wasm-build
WORKDIR /src

# Pinned wasm-pack version (documented in web/README.md)
ARG WASM_PACK_VERSION=0.13.1
RUN rustup target add wasm32-unknown-unknown \
 && curl -sSL "https://github.com/rustwasm/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
    | tar -xz --strip-components=1 -C /usr/local/bin/ --wildcards "*/wasm-pack"

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN wasm-pack build crates/crypto --target web --features wasm

FROM node:22.14.0-bookworm-slim AS web-build
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/tsconfig.json web/build.mjs ./
COPY web/src ./src
COPY web/vendor ./vendor
COPY --from=wasm-build /src/crates/crypto/pkg /src/crates/crypto/pkg
RUN npm ci && npm run typecheck && npm run build

FROM wasm-build AS rust-build
WORKDIR /src
COPY --from=web-build /src/web/dist /src/web/dist
RUN cargo build --release --locked -p nulldrop-cli --bin nulldrop

FROM debian:bookworm-slim
RUN mkdir -p /data && chown 65534:65534 /data
COPY --from=rust-build /src/target/release/nulldrop /usr/local/bin/nulldrop
USER 65534:65534
ENV NULLDROP_BIND=0.0.0.0:8080
ENV NULLDROP_DATA_DIR=/data
EXPOSE 8080
ENTRYPOINT ["nulldrop"]
CMD ["relay", "serve"]
