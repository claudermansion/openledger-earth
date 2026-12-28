# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p api-gateway -p openledger-cli \
    && cp target/release/api-gateway target/release/openledger /usr/local/bin/

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home openledger \
    && install -d -o openledger -g openledger -m 0700 /data
COPY --from=build /usr/local/bin/api-gateway /usr/local/bin/openledger /usr/local/bin/
USER openledger
WORKDIR /data
# Reachable from other containers, therefore the public demo key is off.
ENV BIND_ADDR=0.0.0.0:8080 DATABASE_PATH=/data/openledger.db DEMO_ISSUER=off
VOLUME /data
EXPOSE 8080
# The server shuts down gracefully on SIGINT.
STOPSIGNAL SIGINT
HEALTHCHECK --interval=5s --timeout=3s --retries=10 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080"]
CMD ["api-gateway"]
