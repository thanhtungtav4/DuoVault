# syntax=docker/dockerfile:1
# Local disposable seed ONLY; never used by backend.Dockerfile.
FROM rust:1.90-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,sharing=locked,target=/usr/local/cargo/registry \
    --mount=type=cache,sharing=locked,target=/src/target \
    cargo build --release --locked -p duovault-app --features dev-seed --bin duovault-dev-seed \
    && mkdir -p /out && cp target/release/duovault-dev-seed /out/seed
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/seed /usr/local/bin/dev-seed
USER nonroot
ENTRYPOINT ["/usr/local/bin/dev-seed"]
