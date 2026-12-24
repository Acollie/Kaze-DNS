# Compile on the build machine's own platform and cross-compile for the target.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ARG TARGETOS TARGETARCH TARGETVARIANT
RUN if [ "$TARGETARCH" = "arm" ]; then export GOARM="${TARGETVARIANT#v}"; fi && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -o /kazedns -ldflags="-s -w" .

# Has the CA certificates needed to download blocklists, and little else.
FROM gcr.io/distroless/static-debian12
COPY --from=build /kazedns /kazedns

# Blocklist changes made over HTTP; mount a volume here to keep them.
ENV KAZE_STATE=/data/state.json
VOLUME /data

# DNS
EXPOSE 53/udp 53/tcp
# HTTP API and metrics
EXPOSE 2112/tcp

ENTRYPOINT ["/kazedns"]
