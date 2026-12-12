FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    apache2-dev automake build-essential libcurl4-openssl-dev pkg-config curl ca-certificates
WORKDIR /build
RUN curl -fsSL --retry 3 https://codeload.github.com/crowdsecurity/cs-apache2-bouncer/tar.gz/refs/tags/v1.0.0 -o module.tar.gz && \
    echo 'd24006d72568696d14a8f44f6ba904bd58c2e56414c734bd7e32fd110d233670  module.tar.gz' | sha256sum -c - && \
    tar -xf module.tar.gz --strip-components=1 && \
    autoreconf -fi && ./configure --with-apxs=/usr/bin/apxs2 && make

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends apache2 libcurl4 && \
    a2enmod proxy_http socache_shmcb && a2dissite 000-default && \
    sed -i 's/^Listen 80$/Listen 8080/' /etc/apache2/ports.conf
COPY --from=build /build/.libs/mod_crowdsec.so /usr/lib/apache2/modules/
COPY apache.conf /etc/apache2/sites-enabled/benchmark.conf
CMD ["apache2ctl", "-D", "FOREGROUND"]
