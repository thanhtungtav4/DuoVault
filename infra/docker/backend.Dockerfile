# syntax=docker/dockerfile:1
# Image cho một dịch vụ backend. Build trong CI cho linux/arm64 (ADR-0005), không build trên VPS.
#   docker build -f infra/docker/backend.Dockerfile --build-arg PACKAGE=duovault-app -t duovault-app .
FROM rust:1.90-bookworm AS build
ARG PACKAGE
WORKDIR /src
COPY . .
# locked: Compose build bốn image song song; trên máy trống chúng cùng giải nén
# crate vào một cache và hỏng với "File exists".
RUN --mount=type=cache,sharing=locked,target=/usr/local/cargo/registry \
    --mount=type=cache,sharing=locked,target=/src/target \
    cargo build --release --locked -p "${PACKAGE}" \
    && mkdir -p /out && cp "target/release/${PACKAGE}" /out/service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/service /usr/local/bin/service
ENV BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/service"]
