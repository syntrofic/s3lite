# syntax=docker/dockerfile:1
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release --bin s3lite \
    && mkdir -p /out/data \
    && cp target/release/s3lite /out/s3lite

FROM scratch
COPY --from=build /out/s3lite /s3lite
COPY --from=build --chown=10001:10001 /out/data /data
USER 10001:10001
ENV S3LITE_DATA=/data S3LITE_LISTEN=0.0.0.0:9000
VOLUME /data
EXPOSE 9000
ENTRYPOINT ["/s3lite"]
