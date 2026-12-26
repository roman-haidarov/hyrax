# Take timings and samply profiles natively: Docker Desktop runs a Linux virtual machine, and
# its numbers say nothing about macOS.

ARG UBUNTU=ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

FROM ${UBUNTU} AS toolchain
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
ARG RUST_VERSION=1.100.1
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --no-modify-path --profile minimal --default-toolchain ${RUST_VERSION} \
      --component rustfmt --component clippy --component llvm-tools

FROM ${UBUNTU}
# tini is process 1. Without an init that reaps orphans, a finished grandchild stays a zombie,
# its process group still looks alive, and Hyrax's lifecycle tests fail.
# Tools that measure have the exact versions of the original 24.04 release, which the archive
# keeps: another Valgrind counts differently. The compiler and Git may get security updates.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl g++ git libc6-dbg perl python3 tini unzip xz-utils zip \
      linux-tools-generic=6.8.0-31.31 strace=6.8-0ubuntu2 valgrind=1:3.22.0-0ubuntu3 \
 && rm -rf /var/lib/apt/lists/* \
 && ln -s /usr/lib/linux-tools-*/perf /usr/local/bin/perf \
 && git config --system --add safe.directory '*'
COPY --from=toolchain /opt/rustup /opt/rustup
COPY --from=toolchain /opt/cargo/bin /opt/cargo/bin
ENV RUSTUP_HOME=/opt/rustup HYRAX_DEVTOOLS=/opt/hyrax-devtools \
    PATH=/opt/hyrax-devtools/bin:/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Only what installation reads, so that editing the sources does not reinstall the tools.
WORKDIR /opt/pins
COPY rust-toolchain.toml dev-tools.toml ./
COPY dev/tools.lock.json dev/
COPY scripts/devtools.py scripts/
RUN python3 -B scripts/devtools.py install cargo-nextest cargo-deny cargo-llvm-cov cargo-shear \
      cargo-mutants cargo-fuzz ast-grep jscpd gungraun-runner hyperfine \
 && python3 -B scripts/devtools.py doctor lint test deny mutants coverage fuzz instructions profile-system

# Writable for any uid: the script runs the container as the owner of the source tree.
RUN mkdir -m 1777 /cache /home/dev
# Docker's seccomp profile forbids turning address randomization off, which Gungraun would do.
ENV HOME=/home/dev CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target \
    GUNGRAUN_ALLOW_ASLR=true
WORKDIR /src
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["bash"]
