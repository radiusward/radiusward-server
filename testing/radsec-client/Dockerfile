# An independent RadSec client for radiusward's tests (never for production): radsecproxy forwards what radclient
# and eapol_test send over UDP to the RADIUS server over TLS (RFC 6614) or DTLS (RFC 7360).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get -o Acquire::Retries=5 update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends radsecproxy freeradius-utils eapoltest ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
CMD ["sleep", "infinity"]
