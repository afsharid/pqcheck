.PHONY: check fmt vet test build

check: fmt vet test build

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

test:
	go test ./...

build:
	go build -o bin/pqcheck ./cmd/pqcheck

# Not part of check: builds the six release binaries twice (a few
# minutes). release-repro-negative must see a difference.
.PHONY: release-repro release-repro-negative
release-repro:
	sh scripts/release-repro.sh

release-repro-negative:
	@sh scripts/release-repro.sh v0.0.0 v0.0.1; code=$$?; echo "exit $$code (want 1)"; test $$code -eq 1
