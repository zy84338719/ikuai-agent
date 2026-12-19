.PHONY: build build-linux-amd64 build-linux-arm64 test race clean docker-build

BIN := bin/ikuai-agent

build:
	GOWORK=off go build -o $(BIN) ./cmd/agent

build-linux-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOWORK=off go build -ldflags="-s -w" -o bin/ikuai-agent-linux-amd64 ./cmd/agent

build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOWORK=off go build -ldflags="-s -w" -o bin/ikuai-agent-linux-arm64 ./cmd/agent

test:
	GOWORK=off go test -v ./...

race:
	GOWORK=off go test -race ./...

clean:
	rm -rf bin/

docker-build:
	docker build -t ikuai-agent:latest .
