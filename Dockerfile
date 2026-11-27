# kubestale container image.
#
# The binary is static (CGO disabled), so the runtime image carries nothing
# else: no shell, no package manager. The scanner reads other processes'
# /proc entries, so it runs as root in a hostPID pod with CAP_SYS_PTRACE as its
# only capability; see the scan pod in test/e2e/run.sh.

# Base images are pinned by digest; bump them deliberately.
ARG GO_IMAGE=golang:1.27.4@sha256:fe517acaa580cc7915457080f850c37e618b3c1e750f98b58fc6429b605147a1
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2

# The build stage runs on the build machine's platform and cross-compiles
# for the target, so a multi-arch build needs no emulation.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath \
	-ldflags "-s -w -X main.version=${VERSION}" \
	-o /out/kubestale ./cmd/kubestale
# The notices are read-only files (0444) in a directory anyone can search.
# COPY --chmod would give the directory the files' mode (0444) and leave it
# unsearchable for a process without CAP_DAC_READ_SEARCH.
RUN mkdir -p /out/licenses && cp LICENSE THIRD_PARTY_NOTICES /out/licenses/ \
	&& chmod 0444 /out/licenses/*

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/kubestale /kubestale
COPY --from=build /out/licenses /licenses
# No non-root USER, on purpose. kubestale needs CAP_SYS_PTRACE (and CAP_BPF,
# CAP_PERFMON, CAP_SYS_ADMIN for check). Kubernetes adds capabilities to a
# container's process only while it runs as UID 0: the switch to another UID
# clears them (KEP-2763), and allowPrivilegeEscalation: false also blocks
# file capabilities. The pods drop every other capability, run unprivileged
# with a read-only root filesystem; see docs/architecture.md.
ENTRYPOINT ["/kubestale"]
