# Image for the provider-only egress proxy of the container profiles.
#
# It holds one file, a Linux build of this source tree's `hyrax`, and runs
# `hyrax __egress-proxy`. Build it from the repository root (the build stage compiles
# Hyrax for the Docker host's architecture, arm64 on Apple silicon):
#
#   docker build -t hyrax-egress:local -f docker/egress.Dockerfile .
#
# `[container] egress_image` names it (default `hyrax-egress:local`).

ARG DEBIAN=debian:bookworm-slim

FROM ${DEBIAN} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
# The toolchain is the one pinned in rust-toolchain.toml.
ARG RUST_VERSION=1.100.1
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --profile minimal --default-toolchain ${RUST_VERSION}
ENV PATH=/root/.cargo/bin:${PATH}
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin hyrax \
 && install -m 0755 target/release/hyrax /hyrax

FROM ${DEBIAN}
COPY --from=build /hyrax /usr/local/bin/hyrax
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/hyrax", "__egress-proxy"]
