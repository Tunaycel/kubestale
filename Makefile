BIN     := bin/kubestale
IMAGE   ?= kubestale:dev
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test vet doctor verify-bpf generate image e2e

build:
	go build -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/kubestale

test:
	go vet ./...
	go test ./... -count=1

# Probes kernel, toolchain and cluster tools. Linux only.
doctor:
	./hack/doctor.sh

# Compiles the eBPF program, loads it through the running kernel's verifier,
# attaches it, measures it and unloads it. Linux, root.
verify-bpf:
	./hack/verify-bpf.sh

# Writes the bpf2go output next to internal/observer (v0.2).
generate:
	go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -output-dir internal/observer -go-package observer kubestale bpf/kubestale.bpf.c

image:
	docker build -t $(IMAGE) --build-arg VERSION=$(VERSION) .

# Real kind cluster, real kubelet, real rotation. KEEP=1 keeps the cluster.
e2e:
	./test/e2e/run.sh
