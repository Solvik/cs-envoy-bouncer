# Packages a prebuilt libcrowdsec.so (build context: a directory holding it).
# Built by the release workflow, one native build per architecture.
ARG ENVOY_VERSION=1.40.2

# Init container: copies the module into a shared volume mounted at /dynamic-modules.
FROM busybox:1.37 AS init
LABEL org.opencontainers.image.source=https://github.com/Solvik/cs-envoy-bouncer
LABEL org.opencontainers.image.description="CrowdSec bouncer module for Envoy (init container)"
LABEL org.opencontainers.image.licenses=MIT
COPY libcrowdsec.so /module/libcrowdsec.so
CMD ["cp", "/module/libcrowdsec.so", "/dynamic-modules/"]

# Stock distroless Envoy with the module preinstalled.
FROM envoyproxy/envoy:distroless-v${ENVOY_VERSION} AS envoy
LABEL org.opencontainers.image.source=https://github.com/Solvik/cs-envoy-bouncer
LABEL org.opencontainers.image.description="Envoy with the CrowdSec bouncer dynamic module"
LABEL org.opencontainers.image.licenses=MIT
COPY libcrowdsec.so /usr/lib/envoy/dynamic-modules/libcrowdsec.so
ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/lib/envoy/dynamic-modules
