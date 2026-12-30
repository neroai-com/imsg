# syntax=docker/dockerfile:1

FROM rust:1.89-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler pkg-config zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p clearadi-server --bin clearadi-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -m -d /var/lib/clearadi -s /usr/sbin/nologin clearadi
COPY --from=builder /src/target/release/clearadi-server /usr/local/bin/clearadi-server
USER clearadi
# Default to loopback. A published container port needs an explicit
# non-loopback CLEARADI_BIND plus CLEARADI_TOKEN or CLEARADI_TOKEN_FILE;
# the server refuses to start on a non-loopback bind without a token.
ENV CLEARADI_BIND=127.0.0.1:6969 \
    CLEARADI_STATE_DIR=/var/lib/clearadi/state
VOLUME ["/var/lib/clearadi/state"]
EXPOSE 6969
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s \
    CMD curl -fsS http://127.0.0.1:6969/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/clearadi-server"]
CMD ["serve"]
