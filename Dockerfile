# Multi-stage build; also used for the release images (see .github/workflows/release.yml).
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/hostwall/hostwall/internal/version.Version=${VERSION}" \
      -o /hostwall ./cmd/hostwall
RUN mkdir -p /out/var/lib/hostwall /out/etc/hostwall

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build --chown=65532:65532 /out/ /
COPY --from=build /hostwall /usr/local/bin/hostwall
# Inside a container the dashboard listens on all interfaces; publish it
# carefully, e.g. `-p 127.0.0.1:9443:9443`.
ENV HOSTWALL_CONFIG=/etc/hostwall/hostwall.yaml \
    HOSTWALL_DATA=/var/lib/hostwall \
    HOSTWALL_DASHBOARD=0.0.0.0:9443
# HostWall writes a heartbeat every few seconds; `hostwall health` checks it
# (the image has no shell or curl).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/usr/local/bin/hostwall", "health"]
VOLUME ["/var/lib/hostwall"]
EXPOSE 80 443 443/udp 9443
ENTRYPOINT ["/usr/local/bin/hostwall"]
CMD ["run"]
