# syntax=docker/dockerfile:1
# Builds on the build machine for every target platform (no emulation), then
# copies the binary onto a distroless base with CA certificates.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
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
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN set -eu; read -r target gcc < /build-target; \
    upper=$(echo "$target" | tr 'a-z-' 'A-Z_'); lower=$(echo "$target" | tr '-' '_'); \
    export "CARGO_TARGET_${upper}_LINKER=$gcc" "CC_${lower}=$gcc"; \
    cargo build --locked --release --target "$target" && \
    cp "target/$target/release/conflux-push" /conflux-push

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.source="https://github.com/moe-studios/conflux-push"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"
COPY --from=build --chmod=0555 /conflux-push /usr/local/bin/conflux-push
ENTRYPOINT ["/usr/local/bin/conflux-push"]
