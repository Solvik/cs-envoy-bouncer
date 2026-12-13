# Configuration

Supply JSON as `filter_config` in the [Envoy HTTP dynamic module filter](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/dynamic_modules/v3/dynamic_modules.proto). At least one of `lapi` and `appsec` is required. With Envoy Gateway, the same JSON goes in `dynamicModule[].config` of an `EnvoyExtensionPolicy`. Unknown options fail configuration loading.

## Filter options

```json
{
  "lapi": {
    "cluster": "lapi",
    "api_key_file": "/run/secrets/bouncer_key",
    "startup_action": "deny"
  },
  "appsec": {
    "cluster": "appsec",
    "max_body_bytes": 67108864,
    "failure_action": "deny"
  }
}
```

| Option | Default | Behavior |
| --- | --- | --- |
| `lapi.cluster` | required for LAPI | Explicit Envoy cluster. Configuration callbacks have no route metadata. |
| `lapi.api_key_file` or `lapi.api_key` | required for LAPI | File or inline key, read at configuration load. Reload to rotate files. |
| `lapi.mode` | `stream` | `stream` polls the LAPI stream into a shared cache. `live` queries LAPI per IP and caches the answer. |
| `lapi.backend_alias` | unset | Alias from the route's extension-backends metadata, instead of `lapi.cluster`. Live mode accepts either; stream mode requires `lapi.cluster`. |
| `lapi.update_frequency` | 10 | Stream mode only. Seconds between polls. An ongoing poll skips the next tick. |
| `lapi.timeout_ms` | 30000 (stream), 200 (live) | Timeout for one LAPI call. |
| `lapi.cache_expiration` | 1 | Live mode only. Seconds to cache an answer, as one number or `{"allow": n, "deny": n}`. |
| `lapi.startup_action` | `passthrough` | Stream mode only. Keep AppSec active while waiting for the first snapshot. `deny` returns 503 until the cache is ready. `wait` holds requests for up to `lapi.startup_timeout_ms`. |
| `lapi.startup_timeout_ms` | 1000 | Stream mode only, with `startup_action: wait`. |
| `lapi.failure_action` | `passthrough` | Honor active cached decisions on failure. For misses, continue to AppSec or use `deny` for 503. |
| `appsec.cluster` or `appsec.backend_alias` | required for AppSec | Explicit cluster or alias from the route's `gateway.envoyproxy.io/extension-backends` metadata. |
| `appsec.api_key_file` or `appsec.api_key` | LAPI key | Required when AppSec runs alone. |
| `appsec.path` | `/` | Absolute path, without query, used for the AppSec callout. |
| `appsec.internal_path` | `/crowdsec-internal/challenge/` | Reserved prefix for bot-challenge assets and the solve endpoint. Must start and end with `/`; `/` alone is rejected. See [Bot challenge](#bot-challenge). |
| `appsec.reserve_internal_path` | `true` | Set `false` to stop reserving `appsec.internal_path` for every route: the prefix then behaves like any other path (normal gating, may reach the upstream). Where AppSec still runs on the route, the CrowdSec engine keeps answering its own challenge paths; see [Per-route options](#per-route-options) and [Bot challenge](#bot-challenge). |
| `appsec.max_body_bytes` | 67108864 | Positive byte limit. Oversized inspected requests receive 413. |
| `appsec.timeout_ms` | 30000 | Envoy callout timeout in milliseconds. |
| `appsec.send_timeout_ms`, `appsec.process_timeout_ms` | unset | Optional positive deadlines for sending the request to AppSec and for AppSec to answer after the last frame. |
| `appsec.failure_action` | `deny` | Return 503 on errors. `passthrough` allows requests during AppSec failures unless LAPI already blocked them. |
| `appsec.always_send` | `false` | Inspect even a request already blocked by LAPI. The block remains in force. |
| `ban.status_code` | 403 | HTTP error code from 400 to 599. Used for LAPI bans, and for AppSec bans whose verdict has no valid `http_status` (see below). |
| `ban.template` | [built-in HTML](src/ban.html) | Path to a static UTF-8 HTML file read at configuration load. |
| `ban.redirect_location` | unset | Use a 302 redirect instead of the ban page. |
| `fallback_remediation` | `ban` | Map unknown decision types to `ban` or `captcha`. A `challenge` decision from LAPI is always a ban; other unknown types use `fallback_remediation`. |
| `captcha.*` | unset | Enables captcha remediation: `provider` (`turnstile`, `hcaptcha` or `recaptcha`), `site_key`, `secret_key` or `secret_key_file`, `cookie_secret` or `cookie_secret_file` (at least 32 bytes, distinct from the secret key), `cluster` or `backend_alias` for the provider verification call, `timeout_ms` (3000), `expiration` (3600 seconds, cookie lifetime) and `template` (HTML file containing `{{form}}` once). |
| `metrics.enabled`, `metrics.interval` | on when a LAPI target exists, 1800 | Usage metrics sent to LAPI, with the interval in seconds. |
| `access_metadata` | `false` | Set `crowdsec` dynamic metadata for access logs, such as `appsec` and `result`. |
| `excluded_locations` | `[]` | Exact paths, ignoring the query string. No prefix matching. |

## Per-route options

Set `{"enabled":false}` in `DynamicModuleFilterPerRoute` to skip both checks on one route. The standalone example includes a complete override. Do not use Envoy's generic per-route `FilterConfig` with `disabled: true` instead, or leave a route out of the `EnvoyExtensionPolicy`: then the filter never runs on that route, and the reserved challenge prefix is not protected there.

Options of `DynamicModuleFilterPerRoute` (Envoy applies the most specific of route, virtual host and route configuration):

| Option | Default | Effect |
| --- | --- | --- |
| `enabled` | `true` | `false` skips both checks. |
| `lapi` | `true` | `false` skips the LAPI decision check. |
| `appsec` | `true` | `false` skips AppSec inspection. |
| `reserve_internal_path` | `true` | `false` stops reserving `appsec.internal_path` on this route or virtual host. The prefix is then an ordinary path there. Set it on a virtual host's `typed_per_filter_config` to cover all its routes, e.g. `{"reserve_internal_path":false}`. Both levels must allow it: `true` here cannot re-enable a reservation turned off by `appsec.reserve_internal_path`. |

Warning: where the reservation is off, whether at filter level or per route or virtual host, the prefix is an ordinary path and the fail-closed guarantees of the reserved prefix (see below) no longer apply. If AppSec still runs on that route, requests under the prefix still go to AppSec and the CrowdSec engine answers its own paths (`fpscanner.js`, `pow-worker.js`, `POST submit`, and `custom.js` if configured), so the challenge can complete. Only other paths, and AppSec passthrough failures, reach the upstream. Those engine answers count like any other AppSec response in the metrics (as `dropped`, origin `appsec`). If AppSec is off on that route (`{"appsec":false}`), the prefix is a plain path and the challenge cannot complete there.

Envoy does not merge per-route configs: it uses only the most specific one, so a route-level config replaces its virtual host's (or route configuration's) entirely. A route-level config that omits `reserve_internal_path` re-enables the reservation under a virtual host that disabled it. Set `reserve_internal_path` on every route-level config there, including the routes with `{"appsec":false}` recommended for gRPC.

## Bot challenge

With CrowdSec 1.8 or later, AppSec can answer with a `challenge` verdict: an interstitial page (proof of work and browser fingerprinting) that sets a `__crowdsec_challenge` cookie once solved. The module behaves like CrowdSec's Apache bouncer here: it relays the verdict, reserves a URL prefix for the challenge engine and fails closed. Captcha remains an extra that this module keeps.

- **Relay.** A `challenge` verdict is returned to the client with its status, body and `user_headers`, and one `Set-Cookie` per entry of `user_cookies`. Hop-by-hop and framing headers (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `te`, `trailer`, `upgrade`, `content-length`), `content-encoding` and any `Set-Cookie` inside `user_headers` are dropped: cookies come only from `user_cookies`. `content-type` defaults to `text/html; charset=utf-8`, and `cache-control: no-store` is added if the verdict has no `Cache-Control`. Header names must be RFC 9110 tokens, and values and cookies must be non-empty, at most 4096 bytes, with no control characters other than tab. At most 32 header names (counted on the raw `user_headers` entries, before case-insensitive merging or dropping of the headers above), 8 values per name (names are case-insensitive) and 8 cookies, as in the Apache bouncer. A verdict that breaks these rules is unusable: a ban on a 403, an AppSec failure on a 200. A `challenge` without a body becomes a ban. A `challenge` decision from LAPI is always a ban.
- **Precedence.** ban > challenge > captcha > allow, when both LAPI and AppSec are evaluated. With a LAPI captcha decision and `appsec.always_send: false`, AppSec is not consulted, so the visitor gets the module's captcha, not the AppSec challenge.
- **Reserved prefix.** Unless `appsec.reserve_internal_path` or the per-route `reserve_internal_path` is `false` (see above), requests whose `:path` (query string ignored) starts with `appsec.internal_path` are always sent to AppSec, even on routes with `{"enabled":false}` or `appsec: false`, or under `excluded_locations`. They never reach the upstream. If the final verdict is allow, or AppSec fails with `failure_action: passthrough`, the client gets a local 404 (`crowdsec_challenge_not_found`). If AppSec fails with `deny` and there is no LAPI decision, it gets 503 (`crowdsec_appsec_error`). With a LAPI decision, the LAPI remedy applies. The CrowdSec engine hard-codes `/crowdsec-internal/challenge/`, so the default is the only value that works today. Route that prefix to Envoy and through the filter, as in the [Gateway example](examples/gateway/gateway.yaml).
- **Path normalization.** Prefix matching sees the path as Envoy presents it. Set `normalize_path: true`, `merge_slashes: true` and `path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT` (or `REJECT_REQUEST`) on the HTTP connection manager, as the [standalone example](examples/standalone/envoy.yaml) does, so doubled or encoded slashes cannot bypass or mimic the prefix. `normalize_path` alone does not decode `%2F`.
- **AppSec errors.** 401, 404 and 5xx answers, or an unreadable 200, are AppSec failures and follow `appsec.failure_action`. An unreadable 403 is a ban. Verdicts larger than 2 MiB are rejected.
- **Metrics.** Only the challenge page served on a normal request counts as `dropped` (origin `appsec`, remediation `challenge`). Requests under `appsec.internal_path` (assets, submit endpoint) are engine traffic: they count neither as `processed` nor as `dropped` when answered with a challenge, though a ban on them still counts as `dropped`. With `access_metadata`, the `appsec` and `result` metadata are `challenge`.

### CrowdSec setup for the challenge

- In production, install the hub collection `crowdsecurity/appsec-bot-challenge`. For a custom rule, trigger the challenge from a `post_eval` hook with `SendChallenge()`. `on_challenge` hooks run only for visitors that already present a valid challenge cookie or submission, so they cannot start a challenge. See the tested [fixture](tests/integration/challenge.yaml). Under the reserved prefix, CrowdSec 1.8.3 answers `pow-worker.js`, `fpscanner.js`, `custom.js` (only when an AppSec config ships a detection script) and `POST submit`; any other path there gets the module's local 404.
- Without a `challenge:` block, CrowdSec uses an ephemeral master secret and logs a warning. With several CrowdSec or AppSec replicas, set a shared `challenge.master_secret` in the AppSec configuration so every replica can verify the cookie. This is inferred from the field and the warning, not tested here.
- The challenge assets on 1.8.3 include `fpscanner.js` and `pow-worker.js` under the prefix. The page is about 330 KB for each visitor who has not solved it, so budget the bandwidth.

## Decision handling

One timer per LAPI cluster and API key schedules calls on Envoy's main thread. Overlapping configurations reuse the cache. The first active configuration controls poll timing until it is released. Worker threads read immutable snapshots through `arc-swap`. An IP lookup performs no LAPI call.

The first poll requests `startup=true`. Later polls request deltas. A failed, truncated or invalid response leaves the last snapshot in service and triggers a full resync on the next poll. The JSON reader handles one record at a time with a 64 KiB limit per record. A full snapshot is built while the answer streams in and published only once it is complete and valid. A delta copies only the index shards it changes. In memory, 1 million IPv4 decisions take about 80 MiB, and a lookup takes a few tens of nanoseconds.

In both modes a ban outranks a captcha across all matching decisions, and an unknown type ranks as `fallback_remediation`.

- **Stream mode.** Among equally severe decisions, lookups prefer the longest matching IPv4 or IPv6 prefix, then the latest active update. Each decision keeps its own ID and TTL, so when one expires or is removed, a less specific or older active decision applies again. This differs from the [nginx bouncer's single cached entry](https://docs.crowdsec.net/docs/next/bouncers/nginx/).
- **Live mode.** The module reads the whole LAPI answer and picks the most severe active decision; ties keep the LAPI response order. Because the whole answer is parsed, an unrelated or malformed record anywhere in it makes the lookup fail, and `failure_action` applies. The cache is keyed by `fallback_remediation` too, so configurations with different fallbacks never share a pick.

## Source address

The client IP comes from `source.address` only, never from a header. An IPv6 zone id is ignored: `fe80::1%eth0`, `[fe80::1%eth0]:443` and the URL-encoded `[fe80::1%25eth0]:443` all resolve to `fe80::1`. A zone on an IPv4 address, or an empty address, is not a valid source and is treated as unreadable.

## AppSec ban status

For a ban that comes from AppSec, the module answers with the `http_status` of the verdict. CrowdSec sets it from a rule's `SetReturnCode()` or `RateLimit()`, otherwise from the AppSec configuration's `user_blocked_http_code` (403 by default). There is no special case for any code, 429 included. The status is used only if it lies in 400..=599, so a verdict cannot turn a ban into a success or a redirect. `ban.status_code` still applies to LAPI bans and to AppSec bans with a missing or invalid status (including an unreadable 403). `ban.redirect_location` takes precedence over both.

## AppSec timeouts and outages

When AppSec is unreachable, slow or broken, `appsec.failure_action` decides: `deny` (default) answers 503, `passthrough` lets the request through unless LAPI already blocked it.

- A refused connection fails at once. The connect timeout is the AppSec cluster's `connect_timeout` in Envoy.
- `appsec.timeout_ms` (30 s) bounds the whole exchange, including the client's upload, because the body is streamed during the upload.
- `appsec.process_timeout_ms` bounds only AppSec's thinking time after the last byte. To cut slow verdicts after, say, 500 ms without cutting slow uploads, set `"process_timeout_ms": 500`.
- `appsec.send_timeout_ms` bounds the upload to AppSec.

## AppSec limits

The filter sends each chunk to AppSec using the [CrowdSec protocol](https://docs.crowdsec.net/docs/appsec/protocol/). Envoy holds the body in memory until the verdict. Budget for concurrent uploads. A 200 response that starts before the last request frame is sent causes a local 503.

Because AppSec holds the body until it has a verdict, disable it with `{"appsec":false}` on gRPC streaming routes and on never-ending upload routes, where the request never completes.

Size and time limits must agree across the deployment. Set `body_read_timeout` above the maximum expected upload time, raise `SetMaxBodySize` in the `on_load` hook for larger bodies, and keep `request_body_in_memory_limit` within the Coraza limit. A shorter AppSec read timeout can silently shorten inspection. See the tested [acquisition](tests/integration/acquis.yaml) and [AppSec configuration](tests/integration/appsec.yaml) for 64 MiB bodies.
