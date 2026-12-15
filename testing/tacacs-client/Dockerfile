# Independent TACACS+ clients for radiusward's tests (never for production): Ansible's tacacs_plus (Python) for plain
# TACACS+ and a small program on gotacacs (Go) for TACACS+ over TLS 1.3 (RFC 9887) and plain.
FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS tls
WORKDIR /src
COPY tls/go.mod tls/go.sum ./
RUN go mod download
COPY tls/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /tacacs-tls .

FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
RUN pip install --no-cache-dir --retries 5 tacacs_plus==2.6
COPY tacplus.py /usr/local/lib/tacplus.py
RUN printf '#!/bin/sh\nexec python3 /usr/local/lib/tacplus.py "$@"\n' > /usr/local/bin/tacplus && chmod +x /usr/local/bin/tacplus
COPY --from=tls /tacacs-tls /usr/local/bin/tacacs-tls
WORKDIR /work
CMD ["sleep", "infinity"]
