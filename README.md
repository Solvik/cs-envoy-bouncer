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

With Envoy Gateway, point your `EnvoyProxy` at the image that matches your Envoy minor, then attach the filter to your routes with an `EnvoyExtensionPolicy`:

```yaml
envoyDeployment:
  container:
    image: ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-v1.40
```

With plain Envoy, use the same image instead of `envoyproxy/envoy:distroless-v1.40`, and add the `crowdsec` filter to your listener.

[INSTALL.md](INSTALL.md) walks through both setups, including the CrowdSec side.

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
