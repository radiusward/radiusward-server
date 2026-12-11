# Independent TACACS+ clients for radiusward's tests (never for production): Ansible's tacacs_plus (Python) for plain
# TACACS+ and a small program on gotacacs (Go) for TACACS+ over TLS 1.3 (RFC 9887) and plain.
FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS tls
WORKDIR /src
COPY tls/go.mod tls/go.sum ./
RUN go mod download
COPY tls/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /tacacs-tls .

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN pip install --no-cache-dir --retries 5 tacacs_plus==2.6
COPY tacplus.py /usr/local/lib/tacplus.py
RUN printf '#!/bin/sh\nexec python3 /usr/local/lib/tacplus.py "$@"\n' > /usr/local/bin/tacplus && chmod +x /usr/local/bin/tacplus
COPY --from=tls /tacacs-tls /usr/local/bin/tacacs-tls
WORKDIR /work
CMD ["sleep", "infinity"]
