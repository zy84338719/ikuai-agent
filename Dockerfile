FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/ikuai-agent ./cmd/agent

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/ikuai-agent /usr/local/bin/ikuai-agent
COPY etc/agent.yaml.example /app/etc/agent.yaml
VOLUME ["/app/data"]
ENTRYPOINT ["/usr/local/bin/ikuai-agent"]
CMD ["-config", "/app/etc/agent.yaml"]
