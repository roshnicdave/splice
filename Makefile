.PHONY: build check verify verify-network

build:
	go build -o bin/splice ./cmd/splice

check:
	test -z "$$(gofmt -l cmd internal)"
	go vet ./...
	go test -race -count=1 -timeout=60s ./...

verify: check
	python3 scripts/verify.py

verify-network:
	python3 scripts/verify_network.py
