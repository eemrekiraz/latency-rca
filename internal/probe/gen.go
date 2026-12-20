// Package probe loads and attaches the latency-rca eBPF programs.
package probe

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -D__TARGET_ARCH_x86" -target amd64 -type event -type blame -type addr -type cg_io latrca ../../bpf/latrca.bpf.c -- -I../../bpf
