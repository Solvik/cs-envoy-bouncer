# cs-envoy-bouncer

A [CrowdSec](https://www.crowdsec.net/) bouncer for [Envoy](https://www.envoyproxy.io/) and [Envoy Gateway](https://gateway.envoyproxy.io/), written in Rust as a native Envoy [dynamic module](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/dynamic_modules).

It runs inside the Envoy process. It needs no sidecar, no `ext_authz` service and no WASM VM.

## Features

- **IP decisions from CrowdSec LAPI**, in stream mode (a cache shared by all Envoy workers, with no LAPI call per request) or live mode. A ban always wins over a captcha.
- **AppSec WAF with streamed bodies.** Request bodies go to CrowdSec AppSec chunk by chunk while the client uploads, up to 64 MiB by default. There is no 1 MiB limit and no whole-body buffering before the call.
- **Remediations:** ban page, redirect or custom status (AppSec `SetReturnCode()` and `RateLimit()` are honored), captcha (Turnstile, hCaptcha or reCAPTCHA), and the CrowdSec AppSec **bot challenge**.
- **Usage metrics** sent to LAPI, the same way as the official bouncers.
- **Per-route and per-virtual-host control** with Envoy's per-route configuration.
- **Multi-architecture images** (amd64 and arm64) for every supported Envoy minor: Envoy with the module preinstalled, an init container, and the raw `.so`.

## Compatibility

| Envoy | Envoy Gateway |
| --- | --- |
| 1.40 | 1.10 |
| 1.39 | 1.9 |
| 1.38 | 1.8 |

A module only loads in the Envoy minor it was built for. Tested with CrowdSec 1.8.3.

## Quick start

On Kubernetes with Envoy Gateway, from an empty cluster to a protected demo app:

```sh
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.1 \
  -n envoy-gateway-system --create-namespace \
  --set config.envoyGateway.extensionApis.enableExtensionBackends=true
KEY=$(openssl rand -hex 32)
kubectl create namespace crowdsec
kubectl -n crowdsec create secret generic crowdsec-envoy-key --from-literal=bouncer_key="$KEY"
kubectl -n envoy-gateway-system create secret generic crowdsec-key --from-literal=bouncer_key="$KEY"
helm repo add crowdsec https://crowdsecurity.github.io/helm-charts
helm upgrade --install crowdsec crowdsec/crowdsec -n crowdsec \
  -f https://raw.githubusercontent.com/Solvik/cs-envoy-bouncer/main/examples/gateway/crowdsec-values.yaml
kubectl apply -f https://raw.githubusercontent.com/Solvik/cs-envoy-bouncer/main/examples/gateway/quickstart.yaml
```

With plain Envoy, replace `envoyproxy/envoy:distroless-v1.40.x` with `ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-v1.40`, and add the `crowdsec` filter to your listener.

[INSTALL.md](INSTALL.md) explains each step, how to test it, and how to protect your own routes.

## Documentation

| Document | Contents |
| --- | --- |
| [INSTALL.md](INSTALL.md) | Artifacts, Envoy Gateway (Helm), standalone Envoy, first checks |
| [CONFIGURATION.md](CONFIGURATION.md) | Every option, per-route overrides, decision handling, AppSec, bot challenge, metrics |
| [COMPARING.md](COMPARING.md) | Parity with the nginx and Apache bouncers, and comparison with ext_authz and WASM |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Building, tests, supported Envoy versions, releases |
| [examples/](examples) | Tested standalone Envoy and Envoy Gateway configurations |

## Status

The bouncer is young. Every release is tested against each supported Envoy minor:

- unit tests;
- integration tests with a real CrowdSec 1.8.3: bans, ranges, AppSec with a 49 MiB marker, captcha, bot challenge and LAPI outages;
- an Envoy Gateway test on kind.

It has not yet seen wide production use. A dynamic module runs inside Envoy with no sandbox, so try it on a low-risk listener first.

## License

[MIT](LICENSE). At build time, the build downloads the Envoy Rust SDK from the Envoy release sources. That SDK is licensed under Apache 2.0.
