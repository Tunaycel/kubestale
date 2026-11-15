BIN := bin/kubestale

.PHONY: build test vet generate e2e

build:
	go build -o $(BIN) ./cmd/kubestale

test:
	go vet ./...
	go test ./... -count=1

# Needs Linux, clang and libbpf headers. Writes the bpf2go output next to
# internal/observer (v0.2).
generate:
	go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -output-dir internal/observer -go-package observer kubestale bpf/kubestale.bpf.c

e2e:
	./test/e2e/run.sh
