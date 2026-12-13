# Installing cs-envoy-bouncer

`cs-envoy-bouncer` is a CrowdSec bouncer that runs inside Envoy as a native [dynamic module](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/dynamic_modules). It needs no extra process or sidecar. It:

- checks client IPs against CrowdSec LAPI decisions, from a cache shared by all Envoy workers, in stream or live mode;
- streams request bodies to CrowdSec AppSec before Envoy forwards them, with no 1 MiB limit;
- serves ban pages, captcha (Turnstile, hCaptcha or reCAPTCHA) and the AppSec bot challenge;
- sends usage metrics to LAPI.

## What a release ships

| Artifact | Where | Use it when |
| --- | --- | --- |
| Envoy with the module | `ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-vA.B.C` | You run Envoy Gateway, or you want a drop-in replacement for `envoyproxy/envoy:distroless-vA.B.C`. |
| Init container | `ghcr.io/solvik/cs-envoy-bouncer:vX.Y.Z-envoyA.B` | You keep your own Envoy image and copy the module into a shared volume. |
| Raw library | `libcrowdsec-envoyA.B-linux-{amd64,arm64}.so` on the [releases page](https://github.com/Solvik/cs-envoy-bouncer/releases), with `SHA256SUMS` | You build your own image or package. |

All images are built for `linux/amd64` and `linux/arm64`.

Tags:

- `envoy:distroless-vA.B` always holds the latest Envoy patch of that minor with the latest bouncer release. Use it to receive Envoy security fixes.
- `envoy:distroless-vA.B.C` holds the latest bouncer release for that exact Envoy patch. It stops receiving updates once Envoy publishes a newer patch.
- For an immutable tag, use `envoy:distroless-vA.B.C-vX.Y.Z`.
- `:envoyA.B` always holds the latest init container for that Envoy minor.

## Compatibility

A module is built for one Envoy **minor** release. Envoy checks the module ABI at load time, so a module built for 1.40 does not load in 1.39. Any patch release within that minor works.

| Envoy | Envoy Gateway | Status |
| --- | --- | --- |
| 1.40 | 1.10 | supported |
| 1.39 | 1.9 | supported |
| 1.38 | 1.8 | supported |

The supported list is [`envoy-versions.txt`](envoy-versions.txt). A scheduled workflow follows Envoy patch releases, and each new Envoy minor is added by hand.

Tested with CrowdSec 1.8.3. The AppSec bot challenge needs CrowdSec 1.8 or later.

When you upgrade Envoy or Envoy Gateway to a new minor, switch to the module or image of that minor at the same time.

## 1. Prepare CrowdSec

1. Create one bouncer key per Envoy deployment:

   ```sh
   cscli bouncers add envoy-prod
   ```

   Each key keeps its own LAPI stream cursor, so do not share a key between deployments.
2. To use AppSec, enable an AppSec acquisition listening on a port Envoy can reach (7422 by default), as described in the [CrowdSec AppSec docs](https://docs.crowdsec.net/docs/appsec/quickstart/). The tested setup is in [`tests/integration/acquis.yaml`](tests/integration/acquis.yaml) and [`tests/integration/appsec.yaml`](tests/integration/appsec.yaml). It uses 64 MiB bodies: raise `SetMaxBodySize` in the `on_load` hook if you inspect large uploads.
3. For the bot challenge, install the hub collection `crowdsecurity/appsec-bot-challenge`.

## 2a. Envoy Gateway (Helm)

The official `gateway-helm` chart installs the controller. The Envoy pods it creates are described by an `EnvoyProxy` resource, which supports dynamic modules natively. No fork and no extra chart are needed.

1. Install or upgrade Envoy Gateway with extension backends enabled:

   ```sh
   helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.1 \
     -n envoy-gateway-system --create-namespace \
     --set config.envoyGateway.extensionApis.enableExtensionBackends=true
   ```

2. Store the bouncer key in the namespace where Envoy Gateway runs the proxy pods. With the default chart settings, that is the controller namespace, not the Gateway's (with `provider.kubernetes.deploy.type: GatewayNamespace`, it is the Gateway's namespace):

   ```sh
   kubectl -n envoy-gateway-system create secret generic crowdsec-key --from-literal=bouncer_key='<key>'
   ```

3. Point the `EnvoyProxy` at the image that matches the Envoy version of your Envoy Gateway (1.10.x ships Envoy 1.40.x), and declare the module:

   ```yaml
   apiVersion: gateway.envoyproxy.io/v1alpha1
   kind: EnvoyProxy
   metadata: {name: bouncer, namespace: protected}
   spec:
     provider:
       type: Kubernetes
       kubernetes:
         envoyDeployment:
           container:
             image: ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-v1.40
             volumeMounts:
               - {name: key, mountPath: /run/crowdsec, readOnly: true}
           pod:
             volumes:
               - {name: key, secret: {secretName: crowdsec-key}}
     dynamicModules:
       - name: crowdsec
         source:
           type: Local
           local: {path: /usr/lib/envoy/dynamic-modules/libcrowdsec.so}
         doNotClose: true
   ```

   To keep the stock Envoy image instead, add an init container running `ghcr.io/solvik/cs-envoy-bouncer:vX.Y.Z-envoy1.40`. It copies `libcrowdsec.so` into an `emptyDir` volume mounted at `/dynamic-modules`. Mount that volume in the Envoy container too, and point `dynamicModules[].source.local.path` at the file there. See [`examples/gateway/gateway.yaml`](examples/gateway/gateway.yaml), which mounts it at `/etc/envoy/dynamic-modules`.

4. Reference the `EnvoyProxy` from your `Gateway` (`spec.infrastructure.parametersRef`), then attach the filter to your routes with an `EnvoyExtensionPolicy`:

   ```yaml
   apiVersion: gateway.envoyproxy.io/v1alpha1
   kind: EnvoyExtensionPolicy
   metadata: {name: crowdsec, namespace: protected}
   spec:
     targetRefs:
       - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: app}
     backends:
       - name: lapi
         backendRef: {name: crowdsec, namespace: crowdsec, port: 8080}
       - name: appsec
         backendRef: {name: crowdsec-appsec, namespace: crowdsec, port: 7422}
     dynamicModule:
       - name: crowdsec
         filterName: crowdsec
         config:
           lapi:
             mode: live
             backend_alias: lapi
             api_key_file: /run/crowdsec/bouncer_key
           appsec:
             backend_alias: appsec
             failure_action: deny
   ```

   Cross-namespace `backendRef`s need a `ReferenceGrant` in the CrowdSec namespace. With Envoy Gateway, LAPI stream mode needs an explicit cluster, so use `mode: live` with `backend_alias`.

5. For the bot challenge, route the reserved prefix `/crowdsec-internal/challenge/` through a route covered by the policy (see [Bot challenge](#bot-challenge)).

The full tested manifest is [`examples/gateway/gateway.yaml`](examples/gateway/gateway.yaml). [`tests/kind/run.sh`](tests/kind/run.sh) runs it on kind.

## 2b. Standalone Envoy

The Envoy project publishes no official Helm chart for Envoy alone. Whatever deploys your Envoy (a Deployment, a community chart, systemd, Docker), make three changes:

1. **Image.** Replace `envoyproxy/envoy:distroless-vA.B.C` with `ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-vA.B` (or an exact tag). It already sets `ENVOY_DYNAMIC_MODULES_SEARCH_PATH`.

   Otherwise, mount `libcrowdsec.so` into your own Envoy image, either from the init container or from the release file, and set `ENVOY_DYNAMIC_MODULES_SEARCH_PATH` to its directory.
2. **Filter.** Add the `crowdsec` dynamic module filter before the router, and add clusters for LAPI and AppSec. The module name and the filter name are both `crowdsec`. Keep `do_not_close: true`. [`examples/standalone/envoy.yaml`](examples/standalone/envoy.yaml) is a complete, tested configuration.
3. **Key and client IP.** Mount the bouncer key at the path in `api_key_file`. Configure Envoy's trusted proxies (`xff_num_trusted_hops` or the original IP detection extensions) so that `source.address` is the real client. The filter uses only `source.address`, and returns 503 when Envoy supplies no usable client IP.

With Docker (the image runs as UID 65532, which must be able to read the key file):

```sh
docker run -d --name envoy -p 8080:8080 \
  -v "$PWD/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$PWD/bouncer_key:/run/secrets/bouncer_key:ro" \
  ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-v1.40
```

To check a configuration before you deploy it:

```sh
docker run --rm -v "$PWD/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$PWD/bouncer_key:/run/secrets/bouncer_key:ro" \
  --entrypoint /usr/local/bin/envoy ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-v1.40 \
  --mode validate -c /etc/envoy/envoy.yaml
```

## 3. Configuration

The filter configuration is JSON: `filter_config` in Envoy, `config` in an `EnvoyExtensionPolicy`. At least one of `lapi` and `appsec` is required. An unknown option makes the configuration fail to load.

```json
{
  "lapi": {"cluster": "lapi", "api_key_file": "/run/secrets/bouncer_key", "startup_action": "deny"},
  "appsec": {"cluster": "appsec", "max_body_bytes": 67108864, "failure_action": "deny"}
}
```

| Option | Default | Behavior |
| --- | --- | --- |
| `lapi.cluster` or `lapi.backend_alias` | required for LAPI | Envoy cluster, or an alias from the route's extension backends (live mode only). |
| `lapi.api_key_file` or `lapi.api_key` | required for LAPI | Read when the configuration loads. Reload the configuration to rotate the key. |
| `lapi.mode` | `stream` | `stream` polls the LAPI stream into a shared cache. `live` queries LAPI per IP and caches the answer. |
| `lapi.update_frequency` | 10 | Stream mode. Seconds between polls. |
| `lapi.timeout_ms` | 30000 (stream), 200 (live) | Timeout of one LAPI call. |
| `lapi.cache_expiration` | 1 | Live mode. Seconds to cache an answer, as one number or `{"allow": n, "deny": n}`. |
| `lapi.startup_action` | `passthrough` | Stream mode, before the first snapshot arrives: `passthrough`, `deny` (503) or `wait` (up to `lapi.startup_timeout_ms`, default 1000). |
| `lapi.failure_action` | `passthrough` | When LAPI fails, cached decisions still apply. A miss continues, or gets a 503 with `deny`. |
| `appsec.cluster` or `appsec.backend_alias` | required for AppSec | AppSec endpoint. |
| `appsec.api_key_file` or `appsec.api_key` | the LAPI key | Required when AppSec runs without LAPI. |
| `appsec.path` | `/` | Path of the AppSec request, without query string. |
| `appsec.max_body_bytes` | 67108864 | A request with a larger body gets a 413. |
| `appsec.timeout_ms` | 30000 | AppSec call timeout. `send_timeout_ms` and `process_timeout_ms` are optional finer deadlines. |
| `appsec.failure_action` | `deny` | On AppSec errors, return a 503 (`deny`) or let the request through (`passthrough`). |
| `appsec.always_send` | `false` | Also inspect requests that LAPI already blocked. They stay blocked. |
| `appsec.internal_path` | `/crowdsec-internal/challenge/` | Reserved prefix of the bot challenge. |
| `appsec.reserve_internal_path` | `true` | Set to `false` to stop reserving that prefix (see below). |
| `ban.status_code` | 403 | 400 to 599. AppSec bans use the `http_status` of the verdict when it is valid, for example 429 from `RateLimit()`. |
| `ban.template` | built-in page | Path to a static HTML file. |
| `ban.redirect_location` | unset | Send a 302 to this URL instead of the ban page. |
| `fallback_remediation` | `ban` | Remediation for unknown decision types: `ban` or `captcha`. |
| `captcha.*` | unset | Enables captcha: `provider` (`turnstile`, `hcaptcha` or `recaptcha`), `site_key`, `secret_key[_file]`, `cookie_secret[_file]` (at least 32 bytes), `cluster` or `backend_alias` of the provider, `timeout_ms` (3000), `expiration` (3600 seconds, cookie lifetime), `template` (HTML containing `{{form}}`). |
| `metrics.enabled`, `metrics.interval` | on with LAPI, 1800 | Usage metrics sent to LAPI, and their interval in seconds. |
| `access_metadata` | `false` | Expose the `crowdsec` dynamic metadata to access logs. |
| `excluded_locations` | `[]` | Exact paths, compared without the query string, that skip all checks. |

When several decisions match an IP, a ban always wins over a captcha.

Per-route overrides go in `DynamicModuleFilterPerRoute`, on a route or a virtual host:

| Option | Default | Effect |
| --- | --- | --- |
| `enabled` | `true` | `false` skips every check. |
| `lapi` | `true` | `false` skips the LAPI decision check. |
| `appsec` | `true` | `false` skips AppSec. Use it on gRPC streaming and other endless request bodies, because AppSec holds the body until its verdict. |
| `reserve_internal_path` | `true` | `false` makes the challenge prefix an ordinary path on this route or virtual host. |

Envoy does not merge per-route configurations: it applies only the most specific one. A route-level config therefore replaces the one on its virtual host entirely.

## Bot challenge

With CrowdSec 1.8 or later, AppSec can answer with a challenge page (proof of work and browser fingerprinting). The module relays that page and keeps the prefix `/crowdsec-internal/challenge/` for the CrowdSec engine:

- requests under the prefix always go to AppSec and never reach your application;
- an allowed request under the prefix gets a 404.

The filter must therefore run on a route that matches that prefix. With Envoy Gateway, add an `HTTPRoute` for `PathPrefix /crowdsec-internal/challenge/` and list it in the `EnvoyExtensionPolicy`.

Challenge precedence: ban > challenge > captcha > allow.

## Checking that it works

- An invalid filter configuration makes Envoy reject it at load time: run `--mode validate` first.
- Ban yourself for two minutes, request any page, and expect a 403:

  ```sh
  cscli decisions add --ip <your IP> --duration 2m
  ```

- Usage metrics appear in `cscli metrics` under bouncers, after the first interval.
- Check the release files: `sha256sum -c SHA256SUMS`.
