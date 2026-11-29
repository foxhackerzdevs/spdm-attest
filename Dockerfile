# Stage 1: Build static musl binary
FROM rust:alpine AS builder

RUN apk add --no-cache musl-dev binutils build-base
WORKDIR /usr/src/spdm-attest

COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY benches ./benches

RUN cargo build --release && \
    strip target/release/spdm-attest

# Stage 2: Minimal scratch runtime
FROM scratch

COPY --from=builder /usr/src/spdm-attest/target/release/spdm-attest /spdm-attest

# Run as unprivileged non-root UID
USER 65532:65532

ENTRYPOINT ["/spdm-attest"]
