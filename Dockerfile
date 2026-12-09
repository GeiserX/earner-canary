# earner-canary: one static binary on an empty image.
FROM rust:1.100.1-alpine3.24@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked \
 && cp target/release/earner-canary /earner-canary \
 && /earner-canary --version

FROM scratch
COPY --from=build /earner-canary /earner-canary
# Root inside the container, like many earner images: the probes show what root can do there.
USER 0:0
ENTRYPOINT ["/earner-canary"]
