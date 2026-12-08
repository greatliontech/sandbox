# Extract `internal/nslinux` into shared Linux isolation primitives module

**Lands:** next cross-repo isolation-primitives extraction pass coordinated across `sandbox` and `container` (triaged and rescheduled during single-repo v0.10 hardening because extracting a new shared module spans multiple repositories outside this pass).

## Context & Ruling

`greatliontech/sandbox` (cross-OS, create-only, pure Go, tiered degradation; consumed by `pb` and `ociplug`) and `greatliontech/container` (Linux OCI runtime lifecycle with pod namespace join, `exec`, and PTY; consumed by `nanonetes`, `pmk`, `weaver`, and frozen `pbr`) stay separate products by contract.

Superseding the earlier "independent twins" note in `internal/nslinux/doc.go` (and `container/doc.go`), extract `sandbox/internal/nslinux/` into one small, zero-cgo, Linux-only primitives module (`stdlib + golang.org/x/sys/unix` only, kept separate from `greatliontech/uapigen` C-header ABI generation) while keeping product-level policy in callers:

1. **`cgroupv2`:** combine `internal/nslinux/cgroup.go` (injectable `Hierarchy`, `/proc/swaps` probing) with `container/cgroups.go` (`io.max`, `cpuset`, `Unified`, `inotify` events); callers retain their own swap policy (`sandbox` enforces `memory.swap.max = 0` / `ErrSwapUnaccounted`, whereas `container` honors OCI `SwapMax`).
2. **`seccomp` + `archguard`:** emit raw `[]unix.SockFilter` classic BPF directly over `stdlib + golang.org/x/sys/unix` (dropping `elastic/go-seccomp-bpf` and `golang.org/x/net/bpf` while preserving `internal/nslinux/{seccomp,archguard}.go`'s hardened `TSYNC` non-zero `r1` check and 32-bit `int 0x80` ABI guard, closing the drift in `container/seccomp.go`).
3. **`cap` / `hardening`:** share `internal/nslinux/hardening.go` + pure-Go `capset`/`prctl` (`no_new_privs`, `PR_SET_DUMPABLE`, ambient/bounding/effective sets, capability name mapping) so `container` drops `libcap/cap` (`security.go`, `oci.go`, `nsenter.c`).
4. **`landlock`:** share `internal/nslinux/landlock.go` ABI probing and ruleset application.
5. **`pivot` / `mount`:** share `internal/nslinux/mount.go` (`pivot_root`, private mount propagation, read-only bind-remount hardening) with `container/container.go` (`pivotRoot`).

`sandbox`'s public cross-platform contract (`docs/specs/sandbox.md`) remains unchanged.
