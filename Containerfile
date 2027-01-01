# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Multi-purpose OCI image for nanomdm-agent:
#   1. Standalone scratch binary (UID 10001)
#   2. Single-line OCI layer for bootc / secureblue / Fedora Atomic / RHEL Image Mode:
#        COPY --from=ghcr.io/convexio/nanomdm-agent:0.4.1 /usr/ /usr/
FROM docker.io/library/golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build

ARG VERSION=0.1.0-dev
ARG COMMIT=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/nanomdm-agent ./cmd/nanomdm-agent

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/convexio/nanomdm-agent" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="nanomdm-agent" \
      org.opencontainers.image.description="Minimalist Linux MDM & DDM client for NanoMDM + KMFDDM with LUKS2 CMS recovery key escrow"

COPY --from=build --chmod=0755 /out/nanomdm-agent /usr/bin/nanomdm-agent
COPY --chmod=0644 packaging/systemd/nanomdm-agent.service /usr/lib/systemd/system/nanomdm-agent.service
COPY --chmod=0644 packaging/systemd/nanomdm-agent.timer /usr/lib/systemd/system/nanomdm-agent.timer
COPY --chmod=0644 packaging/linux/nanomdm-agent.tmpfiles /usr/lib/tmpfiles.d/nanomdm-agent.conf
COPY --chmod=0644 packaging/linux/nanomdm-agent.preset /usr/lib/systemd/system-preset/80-nanomdm-agent.preset
COPY --chmod=0644 packaging/desktop/nanomdm-agent-mime.xml /usr/share/mime/packages/nanomdm-agent.xml
COPY --chmod=0644 packaging/desktop/de.convexio.nanomdm-agent.desktop /usr/share/applications/de.convexio.nanomdm-agent.desktop
COPY --chmod=0644 packaging/desktop/de.convexio.nanomdm-agent.policy /usr/share/polkit-1/actions/de.convexio.nanomdm-agent.policy

USER 10001:10001
ENTRYPOINT ["/usr/bin/nanomdm-agent"]
