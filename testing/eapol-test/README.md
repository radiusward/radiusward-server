# eapol_test interop client

`eapol_test` from wpa_supplicant 2.12, built from the release tarball (checksum pinned in the Dockerfile) with TEAP
and EAP-PWD, which the distribution's package lacks, as an independent EAP peer for the RADIUS server's EAP-TLS, PEAP, TTLS
and TEAP — never for production. The build also enables EAP-MD5, GTC, SIM, AKA and AKA′ with wpa_supplicant's SIM
and USIM simulators. Used through Testcontainers by `EapolTestIT` and `ExternalEapComparisonIT` (with `-Pinterop`)
in the RADIUS server module and by `AkaEapolIT` in `testing/test-harness`; a test copies a network configuration
and certificates into `/work` and runs `eapol_test` once per case against the RADIUS server on the host
(`host.docker.internal`, mapped to the host RADIUS server).

Published as `ghcr.io/radiusward/radiusward-test-images:eapol-test-<hash>`; tests pull it and build from this
directory only when that tag is missing ([test images](../../docs/testing/strategy.md#test-images)).

Run by hand:

```bash
docker build -t radiusward-eapol-test testing/eapol-test
docker run --rm -v "$PWD/peap.conf:/work/peap.conf" --add-host host.docker.internal:host-gateway \
    radiusward-eapol-test sh -c 'eapol_test -c peap.conf -a "$(getent hosts host.docker.internal | cut -d" " -f1)" -p 1812 -s secret'
```
