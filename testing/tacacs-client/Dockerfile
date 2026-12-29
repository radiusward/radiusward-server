# Independent TACACS+ clients for radiusward's tests (never for production): Ansible's tacacs_plus (Python) for plain
# TACACS+ and a small program on gotacacs (Go) for TACACS+ over TLS 1.3 (RFC 9887) and plain.
FROM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS tls
WORKDIR /src
COPY tls/go.mod tls/go.sum ./
RUN go mod download
COPY tls/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /tacacs-tls .

FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
RUN pip install --no-cache-dir --retries 5 tacacs_plus==2.6
COPY tacplus.py /usr/local/lib/tacplus.py
RUN printf '#!/bin/sh\nexec python3 /usr/local/lib/tacplus.py "$@"\n' > /usr/local/bin/tacplus && chmod +x /usr/local/bin/tacplus
COPY --from=tls /tacacs-tls /usr/local/bin/tacacs-tls
WORKDIR /work
CMD ["sleep", "infinity"]
