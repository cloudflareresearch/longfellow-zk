# syntax=docker/dockerfile:1
FROM rust:1.97-bookworm AS builder

USER root

# build-essential provides the C compiler/linker the zstd-sys build script
# needs to compile its vendored C zstd implementation.
RUN mkdir -p /var/lib/apt/lists/partial \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY rust/ rust/
COPY demo/ demo/
# The Rust verifier uses ARMv8-A cryptographic instructions on AArch64.
RUN if [ "$(uname -m)" = "aarch64" ]; then \
        RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-feature=+aes,+sha2" \
            cargo build --release --locked --manifest-path demo/Cargo.toml -p longfellow-demo; \
    else \
        cargo build --release --locked --manifest-path demo/Cargo.toml -p longfellow-demo; \
    fi

FROM debian:12-slim AS runtime

# The release binaries need no additional runtime packages.

RUN groupadd --system --gid 10001 longfellow \
    && useradd --system --no-create-home --shell /usr/sbin/nologin \
        --uid 10001 --gid longfellow longfellow \
    && mkdir -p /input /output \
    && chown longfellow:longfellow /output

# The non-root runtime user can execute but not modify these binaries.
COPY --from=builder --chown=root:root /build/demo/target/release/prove /usr/local/bin/prove
COPY --from=builder --chown=root:root /build/demo/target/release/verify /usr/local/bin/verify
RUN chmod 0755 /usr/local/bin/prove /usr/local/bin/verify

USER longfellow

WORKDIR /output
