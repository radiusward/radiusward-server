# An independent RadSec client for radiusward's tests (never for production): radsecproxy forwards what radclient
# and eapol_test send over UDP to the RADIUS server over TLS (RFC 6614) or DTLS (RFC 7360).
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get -o Acquire::Retries=5 update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends radsecproxy freeradius-utils eapoltest ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
CMD ["sleep", "infinity"]
