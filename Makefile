.PHONY: build test test-race

build:
	CGO_ENABLED=0 go build -trimpath -o untib ./cmd/untib

test:
	go test ./...

test-race:
	go test -race -short ./...
