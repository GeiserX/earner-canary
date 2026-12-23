# earner-canary: one static binary on an empty image.
FROM rust:1.100.1-alpine3.24@sha256:8dff9d92dbf2ec89a5f1dca2cc9f1e8fff245268023e8697a1c219c5c175f31d AS build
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
