BIN     := bin/kubestale
IMAGE   ?= kubestale:dev
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test vet doctor verify-bpf generate check-generate notices check-notices test-integration kernel-matrix image e2e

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

# Compiles bpf/kubestale.bpf.c with bpf2go into internal/observer and records
# the source digest that CI checks. Linux, clang.
BPF_SRC := bpf/kubestale.bpf.c
BPF_SUM := internal/observer/kubestale.bpf.c.sha256
generate:
	BPF_CFLAGS="-O2 -g -Wall -Werror -I/usr/include/$$(uname -m)-linux-gnu" go generate ./internal/observer
	sha256sum $(BPF_SRC) > $(BPF_SUM)

# Fails when the C source changed without `make generate`.
check-generate:
	sha256sum -c --quiet $(BPF_SUM)

# Writes THIRD_PARTY_NOTICES from the modules linked into the binary.
notices:
	./hack/notices.sh

# Fails when THIRD_PARTY_NOTICES does not match the modules (runs in CI).
check-notices:
	./hack/notices.sh - | diff -u THIRD_PARTY_NOTICES - || { echo "THIRD_PARTY_NOTICES is stale: run make notices"; exit 1; }

# Loads the generated object into the running kernel and checks the events it
# reports, then runs whole checks against a real tmpfs rotation. Linux; the test binary is built as the user and run as root.
test-integration:
	go test -c -tags integration -o bin/observer.test ./internal/observer/
	go test -c -tags integration -o bin/check.test ./pkg/check/
	sudo ./bin/observer.test -test.v -test.count=1
	sudo ./bin/check.test -test.v -test.count=1

# Boots KERNEL (5.4, 5.10, 5.15, 6.1, 6.6, 6.12) in a QEMU VM and runs the
# integration tests in it. Linux with KVM, docker, qemu, zstd.
kernel-matrix:
	./hack/kernel-matrix.sh $(KERNEL)

image:
	docker build -t $(IMAGE) --build-arg VERSION=$(VERSION) .

# Real kind cluster, real kubelet, real rotation. KEEP=1 keeps the cluster.
e2e:
	./test/e2e/run.sh
