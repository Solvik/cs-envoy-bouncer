ARG ENVOY_MINOR=1.40
FROM rust:1-bookworm AS toolchain
RUN apt-get update && apt-get install -y --no-install-recommends clang libclang-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN rustup component add clippy rustfmt

FROM toolchain AS sdk
ARG ENVOY_MINOR
COPY envoy-versions.txt Cargo.lock ./
COPY scripts/prepare-sdk.sh scripts/Cargo-*.lock scripts/
COPY scripts/sdk/ scripts/sdk/
# Each minor has its own SDK. A minor may pin its own lock file.
RUN ./scripts/prepare-sdk.sh "$ENVOY_MINOR" && \
    if [ -f "scripts/Cargo-$ENVOY_MINOR.lock" ]; then cp "scripts/Cargo-$ENVOY_MINOR.lock" Cargo.lock; fi && \
    awk -v m="$ENVOY_MINOR" '$1 == m && $4 != "-" {print $4}' envoy-versions.txt > /features

FROM sdk AS dependencies
COPY Cargo.toml ./
RUN mkdir -p src && touch src/lib.rs && cargo fetch --locked

FROM dependencies AS test
COPY src/ src/
RUN FEATURES=$(cat /features) && cargo fmt --check && cargo clippy --locked --features "$FEATURES" --all-targets -- -D warnings && cargo test --locked --features "$FEATURES"

FROM dependencies AS build
ARG TARGETARCH
COPY src/ src/
# The distroless image has glibc but no libgcc_s. Rust explicitly links
# the unwinder, so the compiler driver's -static-libgcc alone is insufficient.
ARG ENVOY_MINOR
RUN --mount=type=cache,id=envoy-crowdsec-${TARGETARCH}-${ENVOY_MINOR},target=/src/target \
    FEATURES=$(cat /features) && cargo rustc --locked --features "$FEATURES" --release -- \
      -C link-arg=-static-libgcc -L native="$(dirname "$(gcc -print-file-name=libgcc_eh.a)")" -l static=gcc_eh && \
    cp target/release/libcrowdsec.so /libcrowdsec.so && \
    ! readelf -d /libcrowdsec.so | grep -q 'NEEDED.*libgcc_s'

FROM scratch AS artifact
COPY --from=build /libcrowdsec.so /libcrowdsec.so

FROM busybox:1.37
COPY --from=build /libcrowdsec.so /module/libcrowdsec.so
CMD ["cp", "/module/libcrowdsec.so", "/dynamic-modules/"]
