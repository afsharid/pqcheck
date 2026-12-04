.PHONY: check fmt vet test build

check: fmt vet test build

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

# The real-ssh known_hosts tests run on their own with -v: without -v go
# test prints only "ok" for a package, and a skipped comparison would look
# like a pass. Their SKIPPED or summary line is printed; -count=1 keeps a
# cached line from standing in for a run.
REALSSH = ^TestKnownHosts(AgainstRealSSH|RealSSHWrites)$$

test:
	go test -skip '$(REALSSH)' ./...
	@out="$$(go test -count=1 -v -run '$(REALSSH)' ./internal/sshcheck/ 2>&1)"; code=$$?; \
	if [ $$code -ne 0 ]; then printf '%s\n' "$$out"; exit $$code; fi; \
	printf '%s\n' "$$out" | grep -E '_test\.go:[0-9]+: (SKIPPED|real-ssh)' || \
	{ printf '%s\n' "$$out"; echo "the real-ssh known_hosts tests printed no SKIPPED or summary line"; exit 1; }

build:
	go build -o bin/pqcheck ./cmd/pqcheck

# Not part of check. release-repro builds the release files twice
# (a few minutes); release-repro-negative must see a difference;
# install-e2e needs Docker.
.PHONY: release-repro release-repro-negative install-e2e
release-repro:
	sh scripts/release-repro.sh

release-repro-negative:
	@sh scripts/release-repro.sh v0.0.0 v0.0.1; code=$$?; echo "exit $$code (want 1)"; test $$code -eq 1

install-e2e:
	sh scripts/install-e2e.sh
