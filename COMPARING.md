# How cs-envoy-bouncer compares

This page answers two questions:

1. Does it do what the official CrowdSec bouncers do? It is compared with [`lua-cs-bouncer`](https://github.com/crowdsecurity/lua-cs-bouncer), used by the nginx and OpenResty bouncers, and with the Apache module `cs-apache2-bouncer` (`mod_crowdsec`, v1.0.0).
2. How does it differ from the other Envoy bouncer, [kdwils/envoy-proxy-crowdsec-bouncer](https://github.com/kdwils/envoy-proxy-crowdsec-bouncer), and from WASM filters?

Everything below was checked against the source code of each project on 2026-12-12. Where something was not checked, the cell says so.

## 1. Feature parity with the official bouncers

✅ supported, ❌ not supported, ➖ not applicable.

### Decisions (LAPI)

| Feature | cs-envoy-bouncer | lua-cs-bouncer (nginx) | mod_crowdsec (Apache) |
| --- | --- | --- | --- |
| Live mode (query LAPI per IP, cache the answer) | ✅ `lapi.mode: live` | ✅ `MODE=live` | ✅ `CrowdsecMode live` (default) |
| Stream mode (poll the decision stream) | ✅ default, cache shared by all Envoy workers | ✅ `MODE=stream` | ✅ needs a shared `CrowdsecCache` |
| IP and range decisions | ✅ | ✅ | ✅ |
| Live-mode cache duration | ✅ `cache_expiration`, separate for allow and deny | ✅ `CACHE_EXPIRATION` | ✅ `CrowdsecCacheTimeout` |
| Poll interval | ✅ `update_frequency` | ✅ `UPDATE_FREQUENCY` | ✅ `CrowdsecUpdateFrequency` |
| Remediation for unknown types | ✅ `fallback_remediation` | ✅ `FALLBACK_REMEDIATION` | ✅ `CrowdsecRemediationFallback` |
| Behaviour when LAPI is down or not loaded yet | ✅ `startup_action` and `failure_action` (passthrough, deny or wait) | allows the request | ✅ `CrowdsecFallback` (fail, block or allow) |
| Ban outranks captcha when decisions overlap | ✅ longest prefix, then most recent | one cached entry per IP | not checked |
| Filter by scenario (`SCENARIOS_CONTAINING`, `SCENARIOS_NOT_CONTAINING`) | ❌ | ✅ | ❌ |
| `BOUNCING_ON_TYPE` | ❌ | ✅ | ❌ |
| TLS and client certificates to LAPI | ✅ through the Envoy cluster (TLS, mTLS, SDS) | ✅ `USE_TLS_AUTH`, `SSL_VERIFY` | ✅ HTTPS URL |
| Usage metrics sent to LAPI | ✅ | ✅ | ✅ `CrowdsecMetrics` |

### Remediation

| Feature | cs-envoy-bouncer | lua-cs-bouncer (nginx) | mod_crowdsec (Apache) |
| --- | --- | --- | --- |
| Ban page | ✅ built-in or `ban.template` | ✅ `BAN_TEMPLATE_PATH` | ✅ through Apache `ErrorDocument` |
| Ban status code | ✅ 400-599 | ✅ `RET_CODE` | ✅ 429, 403 or 500 |
| Redirect instead of ban | ✅ `ban.redirect_location` | ✅ `REDIRECT_LOCATION` | ✅ `CrowdsecLocation` |
| Captcha (reCAPTCHA, hCaptcha, Turnstile) | ✅ | ✅ | ❌ (captcha becomes ban) |
| Captcha status code | ❌ | ✅ `CAPTCHA_RET_CODE` | ➖ |
| Exclusions and per-location switch | ✅ `excluded_locations`, plus per route or virtual host | ✅ `EXCLUDE_LOCATION` | ✅ `Crowdsec off` per scope |

### AppSec (WAF)

| Feature | cs-envoy-bouncer | lua-cs-bouncer (nginx) | mod_crowdsec (Apache) |
| --- | --- | --- | --- |
| Inspection by CrowdSec AppSec | ✅ | ✅ | ✅ |
| Request bodies | **Streamed** to AppSec while the client uploads, up to `max_body_bytes` (64 MiB by default), with a 413 above. | Read in full by nginx (in memory, or spooled to a temporary file), then sent. gRPC bodies are skipped. | Up to `CrowdsecAppsecBodyLimit` (1 MiB by default), buffered in memory. Above the limit, the request is dropped or bypasses inspection. |
| Inspect requests already banned | ✅ `always_send` | ✅ `ALWAYS_SEND_TO_APPSEC` | ✅ `CrowdsecAppsecAlwaysSend` |
| Behaviour when AppSec is down | ✅ `failure_action` (deny gives a 503, or passthrough) | ✅ `APPSEC_FAILURE_ACTION` | ✅ `CrowdsecAppsecFailureAction` |
| Timeouts | ✅ total, upload and processing (`timeout_ms`, `send_timeout_ms`, `process_timeout_ms`), plus the cluster's connect timeout | ✅ connect, send, process | ✅ connect and total |
| Status from the verdict (`SetReturnCode()`, `RateLimit()`) on a ban | ✅ 400-599 | ✅ | not checked |
| Bot challenge: relays the page, headers and cookies | ✅ with header validation, as in Apache | ✅ | ✅ |
| Bot challenge: reserved prefix for the engine's assets | ✅ `internal_path`, configurable per route or virtual host | not checked | ✅ `CrowdsecAppsecInternalPath` |

### Summary

On the core features (decisions, ban, redirect, captcha, AppSec, bot challenge and metrics), cs-envoy-bouncer covers what both official bouncers do.

Three `lua-cs-bouncer` options are missing:

- filtering decisions by scenario;
- `BOUNCING_ON_TYPE`;
- a separate HTTP status for the captcha page.

Each is small to add. Open an issue if you need one.

It adds four things:

- request bodies streamed to AppSec during the upload;
- a ban that always outranks a captcha when decisions overlap;
- per-virtual-host control;
- a separate upload deadline and processing deadline for AppSec.

## 2. Compared with kdwils/envoy-proxy-crowdsec-bouncer

kdwils' bouncer is a good project, and the two make different trade-offs.

It is a Go service that Envoy calls through the [`ext_authz`](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter) filter. cs-envoy-bouncer is a library loaded inside Envoy. Most differences follow from that one choice.

| | cs-envoy-bouncer | kdwils (ext_authz) |
| --- | --- | --- |
| Runs | Inside Envoy, as a native `.so` | As a separate Go service, called over gRPC |
| Envoy versions | One build per Envoy minor (1.38 to 1.40) | Any Envoy and any Envoy Gateway: plain gRPC API |
| Failure isolation | None: a bug in the module affects Envoy | A crash stays in the service. Envoy then fails open or closed (`failure_mode_allow`) |
| Cost of an IP check | An in-process memory read | One gRPC round trip per request |
| Request bodies to AppSec | Streamed while the client uploads, up to 64 MiB by default | Buffered by Envoy, then sent in one `CheckRequest`, up to `max_request_bytes`. The docs suggest 64 KiB. |
| Captcha | reCAPTCHA, hCaptcha, Turnstile, served by the filter itself | reCAPTCHA, Turnstile, served on a second listener of the service |
| AppSec bot challenge | ✅ | ✅ |
| Usage metrics to LAPI | ✅ | ✅, plus Prometheus |
| Extras | Per-route and per-virtual-host control | Helm chart, dashboards, webhook notifications |
| Tested against | CrowdSec 1.8.3, Envoy 1.38 to 1.40, Envoy Gateway on kind | CrowdSec 1.7.0 to 1.8.3 (functional matrix) |
| Maturity | New | Released (v0.8.x), more users. Both projects say they are not yet proven in production. |

### Request bodies

This is the main technical difference.

With `ext_authz`, Envoy must buffer the body before calling the service. A body above `max_request_bytes` has two possible outcomes:

- it is refused with a 413;
- with `allow_partial_message`, it is truncated: AppSec sees only the beginning, and the rest still goes to your application.

That is how `ext_authz` works, not a bug in kdwils' code. For APIs with small JSON bodies it is fine. For uploads, large forms or file APIs, the WAF either blocks legitimate traffic or misses what comes after the cut.

A dynamic module can open a stream to AppSec as soon as the headers arrive and forward each chunk as it comes in. Envoy holds the request until the verdict, so nothing reaches the application before AppSec has seen the whole body. The integration tests place an attack marker at different offsets, up to 49 MiB, and check that it is always blocked.

### Which one to pick

- Pick **kdwils** for IP decisions and captcha on any Envoy version, or if you want the bouncer in its own failure domain, a Helm chart and Prometheus metrics, and you do not inspect large bodies.
- Pick **cs-envoy-bouncer** to inspect real request bodies with AppSec (uploads, large JSON, multipart) without truncation. Also pick it for parity with the nginx and Apache bouncers, or to avoid running and scaling an extra service. You must accept one build per Envoy minor, and code with no sandbox inside Envoy.

## 3. WASM and Lua filters in Envoy

The other in-Envoy option is a filter in a WASM VM, such as [coraza-proxy-wasm](https://github.com/corazawaf/coraza-proxy-wasm), or Lua. To block before the application sees anything, such a filter must buffer the whole body, so it is bounded by Envoy's buffer limit (1 MiB per connection by default) and gets a 413 above it. A WASM filter also copies the body into the VM's memory. Coraza's own tracker documents the limit and its memory cost:

- [#97](https://github.com/corazawaf/coraza-proxy-wasm/issues/97): Envoy's 1 MiB default and the 413, with the body buffered twice;
- [#249](https://github.com/corazawaf/coraza-proxy-wasm/issues/249): memory growth with body access enabled;
- [#262](https://github.com/corazawaf/coraza-proxy-wasm/issues/262): slow body inspection.

coraza-proxy-wasm is a WAF with its own rules, not a CrowdSec bouncer.

## 4. Numbers

Measured with the harness in [`tests/benchmark/`](tests/benchmark), on one arm64 host, with each proxy limited to 2 CPUs. The values are medians of 6 alternating trials. They compare this module with the Apache bouncer; kdwils and WASM filters were not measured.

| Workload | cs-envoy-bouncer req/s | mod_crowdsec req/s |
| --- | --- | --- |
| No bouncer | 13720 | 13198 |
| Stream-mode IP check | 13611 | 12734 |
| AppSec, no body | 9330 | 9734 |
| AppSec, 256 KiB body | 1414 | 1386 |
| AppSec, 4 MiB body | 92 | 91 |

Throughput is comparable. The cached IP check costs about 1% over no bouncer.

The decision cache holds 1 million IPv4 decisions in about 80 MiB. A lookup takes a few tens of nanoseconds.
