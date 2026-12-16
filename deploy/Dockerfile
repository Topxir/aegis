# syntax=docker/dockerfile:1

# Build the relay server from the repository. The server has its own Cargo
# workspace, but aegis-core inherits fields from the repository workspace, so
# the whole context is copied and .dockerignore keeps it small.
FROM rust:bookworm AS build
WORKDIR /src
COPY . .
WORKDIR /src/crates/aegis-server
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin aegis \
    && mkdir -p /data \
    && chown aegis:aegis /data
COPY --from=build /src/crates/aegis-server/target/release/aegis-serverd /usr/local/bin/aegis-serverd
USER aegis
VOLUME ["/data"]
EXPOSE 8443
ENTRYPOINT ["aegis-serverd"]
CMD ["--bind=0.0.0.0", "--port=8443", "--data-dir=/data"]
