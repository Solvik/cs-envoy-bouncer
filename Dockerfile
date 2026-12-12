ARG ENVOY_MINOR=1.40
FROM rust:1-bookworm AS toolchain
RUN apt-get update && apt-get install -y --no-install-recommends clang libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN rustup component add clippy rustfmt

FROM toolchain AS sdk-1.40
ENV FEATURES=""
COPY scripts/prepare-sdk.sh scripts/envoy-1.40.2.patch scripts/
COPY poc-dynmod/ poc-dynmod/
RUN ./scripts/prepare-sdk.sh
COPY Cargo.lock ./

FROM toolchain AS sdk-1.38
ENV FEATURES=envoy138
COPY scripts/prepare-1.38.sh scripts/
RUN ./scripts/prepare-1.38.sh
COPY scripts/Cargo-1.38.lock Cargo.lock

FROM sdk-${ENVOY_MINOR} AS dependencies
COPY Cargo.toml ./
RUN mkdir -p src && touch src/lib.rs && cargo fetch --locked

FROM dependencies AS test
COPY src/ src/
RUN cargo fmt --check && cargo clippy --locked --features "$FEATURES" --all-targets -- -D warnings && cargo test --locked --features "$FEATURES"

FROM dependencies AS build
ARG TARGETARCH
COPY src/ src/
# The distroless image has glibc but no libgcc_s. Rust explicitly links
# the unwinder, so the compiler driver's -static-libgcc alone is insufficient.
ARG ENVOY_MINOR
RUN --mount=type=cache,id=envoy-crowdsec-${TARGETARCH}-${ENVOY_MINOR},target=/src/target \
    cargo rustc --locked --features "$FEATURES" --release -- \
      -C link-arg=-static-libgcc -L native="$(dirname "$(gcc -print-file-name=libgcc_eh.a)")" -l static=gcc_eh && \
    cp target/release/libcrowdsec.so /libcrowdsec.so && \
    ! readelf -d /libcrowdsec.so | grep -q 'NEEDED.*libgcc_s'

FROM scratch AS artifact
COPY --from=build /libcrowdsec.so /libcrowdsec.so

FROM busybox:1.37
COPY --from=build /libcrowdsec.so /module/libcrowdsec.so
CMD ["cp", "/module/libcrowdsec.so", "/dynamic-modules/"]
