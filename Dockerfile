# Multi-stage build for the NullDrop single binary (CLI + blind relay + embedded web client).
# Compatible with docker-compose.yml (read_only: true, rw /data volume).

FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS wasm-build
WORKDIR /src

# Pinned wasm-pack version & verified SHA-256 (documented in web/README.md)
ARG WASM_PACK_VERSION=0.13.1
ARG WASM_PACK_SHA256=c539d91ccab2591a7e975bcf82c82e1911b03335c80aa83d67ad25ed2ad06539
RUN rustup target add wasm32-unknown-unknown \
 && curl -fsSL --proto '=https' --tlsv1.2 \
    "https://github.com/rustwasm/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
    -o /tmp/wasm-pack.tar.gz \
 && echo "${WASM_PACK_SHA256}  /tmp/wasm-pack.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/wasm-pack.tar.gz --strip-components=1 -C /usr/local/bin/ --wildcards "*/wasm-pack" \
 && rm -f /tmp/wasm-pack.tar.gz

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN wasm-pack build crates/crypto --target web --features wasm

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS web-build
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

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN mkdir -p /data && chown 65534:65534 /data
COPY --from=rust-build /src/target/release/nulldrop /usr/local/bin/nulldrop
USER 65534:65534
ENV NULLDROP_BIND=0.0.0.0:8080
ENV NULLDROP_DATA_DIR=/data
EXPOSE 8080
ENTRYPOINT ["nulldrop"]
CMD ["relay", "serve"]
