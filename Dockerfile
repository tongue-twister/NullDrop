# Multi-stage build for the NullDrop blind relay.
# Compatible with docker-compose.yml (read_only: true, rw /data volume).

FROM rust:1.89.0-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p nulldrop-relay

FROM debian:bookworm-slim
RUN mkdir -p /data && chown 65534:65534 /data
COPY --from=build /src/target/release/relay /usr/local/bin/relay
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/relay"]
