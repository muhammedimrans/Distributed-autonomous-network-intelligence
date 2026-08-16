# Zero Protocol node image for the local test network.
#
# Addresses TD-11: the repository contained no Dockerfiles, so multi-node integration and
# adversarial testing could not be reproduced.
#
# Constraint: this image MUST NOT contain node identity keys. An image carrying a key is a
# published private key. Identities are generated at container start and discarded on
# teardown (DEVELOPER_PLATFORM_GUIDE.md §5).

FROM rust:1.85-slim AS build
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bin zero

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin zeroproto
COPY --from=build /build/target/release/zero /usr/local/bin/zero
USER zeroproto
ENTRYPOINT ["/usr/local/bin/zero"]
