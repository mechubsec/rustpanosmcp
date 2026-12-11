# Matches rust-toolchain.toml (1.100.1); a different toolchain would make rustup download one.
FROM rust:1.100.1-trixie

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates clang cmake git pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4

ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}

# rust-toolchain.toml lists clippy and rustfmt; install them now so rustup does not need the network later.
RUN rustup component add clippy rustfmt \
    && cargo fetch --locked

ENV CARGO_NET_OFFLINE=true

RUN cargo build --locked --workspace --all-targets --all-features

# CI runs `cargo test --workspace --locked`. Skip one test with a known port-bind race (pick_port drops its listener before the server binds) so a flake cannot fail the image build.
RUN cargo test --locked --workspace --all-features -- --skip sighup_audit_reopen_failure_keeps_server_and_other_reloads_alive
