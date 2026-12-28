# syntax=docker/dockerfile:1
# Development fake-provider/broker only. Never used by production Compose.
FROM rust:1.90-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,sharing=locked,target=/usr/local/cargo/registry \
    --mount=type=cache,sharing=locked,target=/src/target \
    cargo +1.90.0 build --release --locked -p duovault-token-broker --features dev-upload \
    && mkdir -p /out && cp target/release/duovault-token-broker /out/service
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/service /usr/local/bin/service
ENV BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/service"]
