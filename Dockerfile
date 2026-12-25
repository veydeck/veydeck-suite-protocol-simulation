FROM rust:1.100.1-trixie AS rust-builder

WORKDIR /src
ARG TARGETARCH

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# 两个镜像共享下载缓存，同架构串行复用编译目录，产物需在挂载结束前复制出来。
RUN --mount=type=cache,id=veydeck-protocol-simulation-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=veydeck-protocol-simulation-target-${TARGETARCH},target=/src/target,sharing=locked \
    cargo build --release --locked -p protocol-simulation \
    && install -D -m 0755 target/release/protocol-simulation /out/protocol-simulation

FROM debian:trixie-slim

LABEL veydeck.owner="suite"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=rust-builder /out/protocol-simulation /usr/local/bin/protocol-simulation
COPY frontend/dist /app/public

ENV PORT=8080
ENV VEYDECK_FRONTEND_DIR=/app/public
ENV VEYDECK_SUITE_DATA_DIR=/data

EXPOSE 8080

CMD ["protocol-simulation"]
