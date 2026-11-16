package observer

// The eBPF object is compiled from bpf/kubestale.bpf.c and embedded by the
// files bpf2go writes next to this one (kubestale_bpfel.go, .o). Regenerate
// with `make generate` on Linux after changing the C source; CI fails when the
// recorded source digest no longer matches.
//
// The program uses only BTF-relocated reads and BPF_PROG arguments, no
// pt_regs, so one little-endian object serves amd64 and arm64.
//
// BPF_CFLAGS comes from the Makefile, which adds the host's multiarch include
// directory for <asm/types.h>.

//go:generate go tool bpf2go -cc clang -target bpfel -output-stem kubestale -type open_event -type watch_key -type watch_val kubestale ../../bpf/kubestale.bpf.c
