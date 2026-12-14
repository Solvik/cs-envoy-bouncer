# Installing cs-envoy-bouncer

This guide installs the bouncer on Envoy Gateway or on standalone Envoy. See the [README](README.md) for an overview.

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

On Kubernetes, the quick start in section 2a installs CrowdSec with the official chart and registers the key for you.

## 2a. Envoy Gateway (Helm)

The official `gateway-helm` chart installs the controller. The Envoy pods it creates are described by an `EnvoyProxy` resource, which supports dynamic modules natively. No fork and no extra chart are needed.

### Quick start

Four steps, from an empty cluster to a protected demo app. Each command uses an official chart or a file from [`examples/gateway/`](examples/gateway).

1. Install Envoy Gateway with extension backends enabled:

   ```sh
   helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.1 \
     -n envoy-gateway-system --create-namespace \
     --set config.envoyGateway.extensionApis.enableExtensionBackends=true
   ```

2. Create a bouncer key, then store it twice: once for CrowdSec, which registers it, and once in the namespace where Envoy Gateway runs the proxy pods. With the default chart settings, that is `envoy-gateway-system`.

   ```sh
   KEY=$(openssl rand -hex 32)
   kubectl create namespace crowdsec
   kubectl -n crowdsec create secret generic crowdsec-envoy-key --from-literal=bouncer_key="$KEY"
   kubectl -n envoy-gateway-system create secret generic crowdsec-key --from-literal=bouncer_key="$KEY"
   ```

   With `provider.kubernetes.deploy.type: GatewayNamespace`, create `crowdsec-key` in the Gateway's namespace instead.

3. Install CrowdSec with LAPI and AppSec. Skip this step if you already run CrowdSec: register the key with `cscli bouncers add envoy --key "$KEY"`, then adapt the service names in step 4.

   ```sh
   helm repo add crowdsec https://crowdsecurity.github.io/helm-charts
   helm upgrade --install crowdsec crowdsec/crowdsec -n crowdsec \
     -f https://raw.githubusercontent.com/Solvik/cs-envoy-bouncer/main/examples/gateway/crowdsec-values.yaml
   ```

4. Deploy [`quickstart.yaml`](examples/gateway/quickstart.yaml), which contains:

   - the `EnvoyProxy` using the bouncer image;
   - a `Gateway`;
   - a demo app and its `HTTPRoute`;
   - the `ReferenceGrant` that lets the policy reach CrowdSec;
   - the `EnvoyExtensionPolicy`.

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/Solvik/cs-envoy-bouncer/main/examples/gateway/quickstart.yaml
   ```

Try it. On minikube or kind, the Gateway gets no external address, so forward a port:

```sh
kubectl -n envoy-gateway-system port-forward \
  $(kubectl -n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=web -o name) 8080:80 &
curl -i localhost:8080/        # 200 hello
curl -i localhost:8080/.env    # 403, blocked by AppSec
```

Through a port-forward, Envoy sees the client as `127.0.0.1`. To test a ban:

```sh
kubectl -n crowdsec exec deploy/crowdsec-lapi -- cscli decisions add --ip 127.0.0.1 --duration 2m
curl -i localhost:8080/        # 403, ban page
```

### Protecting your own routes

Keep these resources from `quickstart.yaml`, and point the policy's `targetRefs` at your own `HTTPRoute`s (or at a `Gateway`):

- the `EnvoyProxy`, referenced from your `Gateway`'s `spec.infrastructure.parametersRef`;
- the `ReferenceGrant`;
- the `EnvoyExtensionPolicy`.

The policy uses LAPI live mode: with Envoy Gateway, stream mode needs an explicit Envoy cluster. [CONFIGURATION.md](CONFIGURATION.md) lists every option of its `config` block.

Pick the bouncer image that matches the Envoy version of your Envoy Gateway. Envoy Gateway 1.10.x ships Envoy 1.40.x, so it needs `envoy:distroless-v1.40` (see [Compatibility](#compatibility)).

For the bot challenge, also route the reserved prefix `/crowdsec-internal/challenge/` through a route covered by the policy (see [Bot challenge](#bot-challenge)).

### Keeping the stock Envoy image

Instead of the bouncer image, an init container can copy the module into a shared volume:

```yaml
spec:
  provider:
    type: Kubernetes
    kubernetes:
      envoyDeployment:
        container:
          image: envoyproxy/envoy:distroless-v1.40.2
          volumeMounts:
            - {name: key, mountPath: /run/crowdsec, readOnly: true}
            - {name: modules, mountPath: /dynamic-modules, readOnly: true}
        initContainers:
          - name: crowdsec-module
            image: ghcr.io/solvik/cs-envoy-bouncer:envoy1.40
            volumeMounts:
              - {name: modules, mountPath: /dynamic-modules}
        pod:
          volumes:
            - {name: key, secret: {secretName: crowdsec-key}}
            - {name: modules, emptyDir: {}}
  dynamicModules:
    - name: crowdsec
      source:
        type: Local
        local: {path: /dynamic-modules/libcrowdsec.so}
      doNotClose: true
```

## 2b. Standalone Envoy

The Envoy project publishes no official Helm chart for Envoy alone. Whatever deploys your Envoy (a Deployment, a community chart, systemd, Docker), make three changes:

1. **Image.** Replace `envoyproxy/envoy:distroless-vA.B.C` with `ghcr.io/solvik/cs-envoy-bouncer/envoy:distroless-vA.B` (or an exact tag). It already sets `ENVOY_DYNAMIC_MODULES_SEARCH_PATH`.

   Otherwise, mount `libcrowdsec.so` into your own Envoy image, either from the init container or from the release file, and set `ENVOY_DYNAMIC_MODULES_SEARCH_PATH` to its directory.
2. **Filter.** Add the `crowdsec` dynamic module filter before the router, and add clusters for LAPI and AppSec. The module name and the filter name are both `crowdsec`. Keep `do_not_close: true`. [`examples/standalone/envoy.yaml`](examples/standalone/envoy.yaml) is a complete, tested configuration.
3. **Key and client IP.** Mount the bouncer key at the path in `api_key_file`. Configure Envoy's trusted proxies (`xff_num_trusted_hops` or the original IP detection extensions) so that `source.address` is the real client. The filter uses only `source.address`, and returns 503 when Envoy supplies no usable client IP.

With Docker (the image runs as UID 65532, which must be able to read the key file):

```sh
docker run -d --name envoy -p 10000:10000 \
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

The filter configuration is JSON: `filter_config` in Envoy, `config` in an `EnvoyExtensionPolicy`. A minimal start:

```json
{
  "lapi": {"cluster": "lapi", "api_key_file": "/run/secrets/bouncer_key"},
  "appsec": {"cluster": "appsec", "failure_action": "deny"}
}
```

Before you go to production, review these options:

- `lapi.mode` (`stream` or `live`);
- `lapi.startup_action` and `lapi.failure_action`, which decide what happens when LAPI is unreachable;
- `appsec.failure_action` and `appsec.max_body_bytes`;
- `excluded_locations`, for health checks;
- `{"appsec":false}` on gRPC streaming routes.

[CONFIGURATION.md](CONFIGURATION.md) lists every option and its default.

## Bot challenge

With CrowdSec 1.8 or later, AppSec can answer with a challenge page (proof of work and browser fingerprinting). The module relays that page and keeps the prefix `/crowdsec-internal/challenge/` for the CrowdSec engine:

- requests under the prefix always go to AppSec and never reach your application;
- an allowed request under the prefix gets a 404.

The filter must therefore run on a route that matches that prefix. With Envoy Gateway, add an `HTTPRoute` for `PathPrefix /crowdsec-internal/challenge/` and list it in the `EnvoyExtensionPolicy`.

Challenge precedence: ban > challenge > captcha > allow. Details and CrowdSec settings are in [CONFIGURATION.md](CONFIGURATION.md#bot-challenge).

## Checking that it works

- An invalid filter configuration makes Envoy reject it at load time: run `--mode validate` first.
- Ban yourself for two minutes, request any page, and expect a 403:

  ```sh
  cscli decisions add --ip <your IP> --duration 2m
  ```

- Usage metrics appear in `cscli metrics` under bouncers, after the first interval.
- Check the release files: `sha256sum -c SHA256SUMS`.
