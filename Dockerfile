# syntax=docker/dockerfile:1
# Builds on the build machine for every target platform (no emulation), then
# copies the binary onto a distroless base with CA certificates.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-gnu; gcc=x86_64-linux-gnu-gcc; pkg="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
      arm64) target=aarch64-unknown-linux-gnu; gcc=aarch64-linux-gnu-gcc; pkg="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if ! command -v "$gcc" >/dev/null; then \
      apt-get update && apt-get install -y --no-install-recommends $pkg && rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$target"; \
    printf '%s %s\n' "$target" "$gcc" > /build-target
WORKDIR /src
COPY <<'EOF' /build.sh
set -eu
read -r target gcc < /build-target
upper=$(echo "$target" | tr 'a-z-' 'A-Z_'); lower=$(echo "$target" | tr '-' '_')
export "CARGO_TARGET_${upper}_LINKER=$gcc" "CC_${lower}=$gcc"
cargo build --locked --release --target "$target"
EOF
# The dependencies in a layer of their own, built with empty sources, which
# stays in the cache until Cargo.toml or Cargo.lock changes.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs && \
    sh /build.sh && rm -r src
COPY src src
# Cargo goes by the time of a file, and these can be older than the empty ones.
RUN set -eu; find src -name '*.rs' -exec touch {} +; sh /build.sh; \
    read -r target gcc < /build-target; \
    cp "target/$target/release/caelum-push" /caelum-push

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.source="https://github.com/caelum-im/caelum-push"
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build --chmod=0555 /caelum-push /usr/local/bin/caelum-push
ENTRYPOINT ["/usr/local/bin/caelum-push"]
