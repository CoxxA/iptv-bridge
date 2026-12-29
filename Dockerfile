# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS builder
WORKDIR /src

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X github.com/CoxxA/iptv-bridge/internal/version.Version=${VERSION} -X github.com/CoxxA/iptv-bridge/internal/version.Commit=${COMMIT} -X github.com/CoxxA/iptv-bridge/internal/version.Date=${DATE}" \
    -o /out/iptv-bridge ./cmd/iptv-bridge

FROM alpine:3.21
RUN apk add --no-cache iproute2 ca-certificates tzdata
COPY --from=builder /out/iptv-bridge /usr/local/bin/iptv-bridge

VOLUME ["/config"]
EXPOSE 5141

ENTRYPOINT ["/usr/local/bin/iptv-bridge"]
CMD ["run", "-c", "/config/config.yaml", "--listen", "0.0.0.0:5141"]
