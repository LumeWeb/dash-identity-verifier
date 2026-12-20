# Build stage: Rust >= 1.98 (workspace requires it) + protoc >= 25 from GitHub releases.
# NOTE: distro protobuf-compiler (3.21.x) breaks tenderdash-proto's version parser; use upstream.
FROM rust:1-bookworm AS builder
ARG PROTOC_VERSION=25.3
# clang: required by rs-x11-hash's build script (pulled in via dash-pkc in the
# platform 5.1.x dependency tree); the host toolchain has it, the image does not.
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl unzip ca-certificates pkg-config clang \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/protoc.zip \
        "https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-linux-x86_64.zip" \
    && unzip -oq /tmp/protoc.zip -d /opt/protoc \
    && rm /tmp/protoc.zip
ENV PATH="/opt/protoc/bin:${PATH}"

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
# Warm the dependency cache so source edits do not recompile the world.
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs \
    && cargo build --release --lib 2>/dev/null || true \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release

# Runtime stage: minimal Debian, non-root (uid 65534 = nobody, already present), curl for healthcheck.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/dash-identity-verifier /usr/local/bin/dash-identity-verifier

USER 65534:65534
EXPOSE 8080
ENV LISTEN_ADDR=0.0.0.0:8080 RUST_LOG=info
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/dash-identity-verifier"]