FROM rust:1-alpine AS build

RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The size-optimised release profile is slow to build on a Raspberry Pi;
# size does not matter inside the image.
ENV CARGO_PROFILE_RELEASE_OPT_LEVEL=3 \
    CARGO_PROFILE_RELEASE_LTO=thin \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
RUN cargo build --release --locked

FROM alpine:3.23

LABEL org.opencontainers.image.source="https://github.com/novag/mdns-tunneller"

RUN apk add --no-cache jq
COPY --from=build /src/target/release/mdns-tunneller /usr/bin/mdns-tunneller
COPY run.sh /run.sh

CMD ["/run.sh"]
