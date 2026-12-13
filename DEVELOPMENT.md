# Development

You only need Docker with BuildKit and Compose. Run every command from the repository root.

## Build and test

```sh
docker build --target test .                       # rustfmt, Clippy and unit tests (Envoy 1.40)
docker build --build-arg ENVOY_MINOR=1.39 --target test .
./tests/integration/run.sh                          # LAPI stream mode against a real CrowdSec
./scripts/verify.sh                                 # every supported minor, every integration mode
```

`tests/integration/run.sh MODE` starts Envoy, CrowdSec 1.8.3 and a Python backend on an internal Docker network, runs one scenario, then removes the stack. It publishes no ports and uses a disposable bouncer key.

Modes:

| Mode | Covers |
| --- | --- |
| `stream` (default) | IP and range bans added and removed with `cscli`, an Envoy restart with an active range ban, and AppSec uploads: a marker at different offsets up to 49 MiB, size limits, concurrent uploads, CrowdSec down. |
| `live` | The same in LAPI live mode, plus live-cache checks. |
| `challenge` | The AppSec bot challenge, the reserved prefix, and behaviour with AppSec down. |
| `metrics` | Usage metrics accepted by LAPI. |
| `captcha` | A captcha decision, then a ban that a solved captcha must not override. Set `CAPTCHA_PROVIDER` to `turnstile`, `hcaptcha` or `recaptcha`. |
| `timeouts` | LAPI and AppSec timeouts, and an Envoy start with CrowdSec down. |

Every request carries a forged `X-Forwarded-For`, so the ban checks prove that only `source.address` counts. They also check exact exclusions and per-route overrides. The upload tests compare the backend's SHA-256 with the original body, with both fixed-length and chunked requests.

The marker rule exercises form-encoded bodies. Test your own rules against the content types your application actually receives.

`./tests/kind/run.sh` deploys Envoy Gateway 1.10 on a throwaway kind cluster and runs the [Gateway example](examples/gateway/gateway.yaml) in live and stream modes. It needs `kind` and `kubectl`, and uses its own kubeconfig.

## Working with Cargo

```sh
./scripts/prepare-sdk.sh                            # Envoy 1.40 SDK into .build/envoy-sdk
docker build --target toolchain -t envoy-crowdsec-toolchain:dev .
./scripts/cargo-docker.sh test --locked
./scripts/cargo-docker.sh clippy --locked --all-targets -- -D warnings
```

With a local Linux Rust toolchain, Clang, libclang and `patch`, you can also run Cargo directly after `./scripts/prepare-sdk.sh`. Outside Docker, only Envoy 1.40 is supported: the other minors need GNU sed and their own lock file, which the Dockerfile handles.

To time the decision cache in release mode, with `BENCH_N` IPs (250000 by default):

```sh
BENCH_N=1000000 ./scripts/cargo-docker.sh test --release --locked cache_costs -- --ignored --nocapture
```

## Supported Envoy versions

[`envoy-versions.txt`](envoy-versions.txt) lists each supported Envoy minor, newest first. Each line gives the pinned release, the sha256 of its GitHub source archive and the cargo features.

For each minor, `scripts/prepare-sdk.sh MINOR`:

1. downloads the Rust SDK from that archive;
2. checks the checksum;
3. runs `scripts/sdk/MINOR.sh`.

That script adapts the SDK. On 1.40, it forwards the configuration argument that the scheduled callback otherwise drops. On 1.38 and 1.39, it backports shared filter receivers. A minor can pin its own `scripts/Cargo-MINOR.lock`.

- **Patch releases.** The `Envoy updates` workflow runs every day. When Envoy ships a patch release of a supported minor, it updates the release and checksum in a rolling `envoy-updates` pull request. You can also run `./scripts/update-envoy.sh` by hand.
- **New minor.** The same workflow opens an issue. To add the minor:
  1. add a line at the top of `envoy-versions.txt`;
  2. write `scripts/sdk/MINOR.sh`;
  3. add a lock file if Cargo needs one;
  4. run `./scripts/verify.sh MINOR`.

  Drop minors that are past their [end of life](https://github.com/envoyproxy/envoy/blob/main/RELEASES.md).

## Releasing

1. Set `version` in `Cargo.toml`.
2. Merge, then push the tag `vX.Y.Z`.

The `Release` workflow then does the following:

1. runs the test workflow;
2. builds each module natively on amd64 and arm64;
3. checks that stock Envoy loads it, and that the packaged Envoy image validates;
4. publishes the images to GHCR and attaches the `.so` files and `SHA256SUMS` to the GitHub release.

A manual run of the workflow builds and validates everything, but publishes nothing.

After the first release, make the new GHCR packages public in their package settings.
