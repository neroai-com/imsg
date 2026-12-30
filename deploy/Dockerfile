# syntax=docker/dockerfile:1

FROM rust:1.89-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler pkg-config zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin imsg -p imsg \
    && cargo build --release --locked --bin clearadi-server -p clearadi-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -m -d /var/lib/imsg -s /usr/sbin/nologin imsg
COPY --from=builder /src/target/release/imsg /usr/local/bin/imsg
COPY --from=builder /src/target/release/clearadi-server /usr/local/bin/clearadi-server
USER imsg
ENV IMSG_STATE_DIR=/var/lib/imsg/state
VOLUME ["/var/lib/imsg/state"]
ENTRYPOINT ["/usr/local/bin/imsg"]
CMD ["listen", "--interval", "10"]
