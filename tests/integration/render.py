"""Produce test variants from the standalone Envoy example using only stdlib."""
import json
import os
from pathlib import Path
import sys
import textwrap

base = Path("../../examples/standalone/envoy.yaml").read_text()
prefix, body = base.split("value: |\n", 1)
indent = body[:len(body) - len(body.lstrip())]
config, end = json.JSONDecoder().raw_decode(body, len(indent))
if sys.argv[1] == "benchmark":
    start = prefix.index("                        - match: {path: /ready}")
    stop = prefix.index("                        - match: {prefix: /}", start)
    stream = prefix[start:stop].replace("/ready", "/stream").replace(
        "&module", "*module").replace('{"enabled":false}', '{"appsec":false}')
    # The first route already declared the module anchor.
    module = stream.index("                                name: crowdsec")
    stream = stream[:module] + stream[stream.index("                              filter_name:", module):]
    prefix = prefix[:stop] + stream + prefix[stop:]
elif sys.argv[1] == "timeouts":
    config["lapi"].update(startup_action="wait", startup_timeout_ms=500, failure_action="deny")
    config["appsec"].update(cluster="backend", path="/inspect", send_timeout_ms=250, process_timeout_ms=250)
    config["access_metadata"] = True
elif sys.argv[1] == "metrics":
    config["metrics"] = {"interval": 2}
    prefix = "admin:\n  address: {socket_address: {address: 0.0.0.0, port_value: 9901}}\n" + prefix
elif sys.argv[1] == "challenge":
    # A route with the module disabled, under the reserved prefix: the prefix
    # must still be inspected and never reach the backend.
    route = "                        - match: {prefix: /}"
    start = prefix.index("                        - match: {path: /ready}")
    disabled = prefix[start:prefix.index(route)].replace("/ready", "/crowdsec-internal/challenge/disabled/").replace(
        "{path:", "{prefix:").replace("&module", "*module")
    module = disabled.index("                                name: crowdsec")
    disabled = disabled[:module] + disabled[disabled.index("                              filter_name:", module):]
    prefix = prefix.replace(route, disabled + route, 1)
    # A second virtual host with the reservation turned off at vhost level: the
    # prefix is then an ordinary path there and reaches the backend.
    vhost = '''                    - name: open
                      domains: ["open.test"]
                      typed_per_filter_config:
                        envoy.filters.http.dynamic_modules:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilterPerRoute
                          dynamic_module_config: *module
                          filter_name: crowdsec
                          filter_config:
                            "@type": type.googleapis.com/google.protobuf.StringValue
                            value: '{"reserve_internal_path":false}'
                      routes:
                        - match: {prefix: /}
                          route: {cluster: backend, timeout: 90s}
'''
    prefix = prefix.replace("                http_filters:", vhost + "                http_filters:", 1)
    config["access_metadata"] = True
    config["appsec"]["failure_action"] = "passthrough"
    config["excluded_locations"].append("/crowdsec-internal/challenge/excluded")
elif sys.argv[1] in ("live","captcha"):
    config["lapi"] = {
        "mode": "live",
        "cluster": "lapi",
        "api_key_file": "/run/secrets/bouncer_key",
        "cache_expiration": {"allow": 1, "deny": 2},
        "timeout_ms": 2000,
        "failure_action": "deny",
    }
    if sys.argv[1] == "captcha":
        config["lapi"]["cache_expiration"] = 0
        config["captcha"] = {
            "cluster": "backend", "provider": os.getenv("CAPTCHA_PROVIDER", "turnstile"), "site_key": "test-key",
            "secret_key": "mock+key", "cookie_secret": "local-integration-only-secret-0123456789",
        }
else:
    raise ValueError(sys.argv[1])
print(prefix + "value: |\n" + textwrap.indent(json.dumps(config, indent=2), indent)
      + body[end:], end="")
