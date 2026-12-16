# Phase 00 placeholder build for the relay. Hardened in Phase 02.
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p nulldrop-relay

FROM debian:stable-slim
COPY --from=build /src/target/release/relay /usr/local/bin/relay
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/relay"]
