ARG IMAGE_REGISTRY=docker.io/library

FROM --platform=$BUILDPLATFORM ${IMAGE_REGISTRY}/node:22-alpine AS ui

WORKDIR /ui

COPY web/package.json web/package-lock.json* ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
RUN mkdir -p /internal/ui/dist && npm run build

FROM --platform=$BUILDPLATFORM ${IMAGE_REGISTRY}/golang:1.26.12-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

COPY --from=ui /internal/ui/dist ./internal/ui/dist

ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ARG TARGETOS=linux
ARG TARGETARCH

RUN mkdir -p /skel/var/lib/xeronmx

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
      -trimpath \
      -ldflags="-s -w \
        -X github.com/xeron-be/xeron-mx/internal/version.Version=${VERSION} \
        -X github.com/xeron-be/xeron-mx/internal/version.Commit=${COMMIT} \
        -X github.com/xeron-be/xeron-mx/internal/version.Date=${DATE}" \
      -o /out/xeronmx ./cmd/xeronmx

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
      -trimpath \
      -ldflags="-s -w \
        -X github.com/xeron-be/xeron-mx/internal/version.Version=${VERSION} \
        -X github.com/xeron-be/xeron-mx/internal/version.Commit=${COMMIT} \
        -X github.com/xeron-be/xeron-mx/internal/version.Date=${DATE}" \
      -o /out/xeronmxctl ./cmd/xeronmxctl

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/xeronmx /xeronmx
COPY --from=build /out/xeronmxctl /xeronmxctl
COPY --from=build --chown=65532:65532 /skel/var/lib/xeronmx /var/lib/xeronmx

USER 65532:65532

EXPOSE 25 587 8080
VOLUME ["/var/lib/xeronmx"]

ENV XERONMX_DATA_DIR=/var/lib/xeronmx

ENTRYPOINT ["/xeronmx"]
