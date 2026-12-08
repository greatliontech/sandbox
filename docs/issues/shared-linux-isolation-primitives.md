# Extract `internal/nslinux` into a shared Linux isolation primitives module

**Lands:** Next cross-repo isolation-primitives extraction pass (triaged and
rescheduled during single-repo v0.10 hardening because extracting a new shared
module spans multiple repositories outside this pass).

## Context and Ruling

`greatliontech/sandbox` (cross-OS, create-only, pure Go, tiered degradation)
and full Linux OCI container runtimes (namespace join, `exec`, and PTY
lifecycle) remain separate products by contract.

Extract `internal/nslinux/` into one small, zero-cgo, Linux-only primitives
module (`stdlib` plus `golang.org/x/sys/unix` only) while keeping
product-level policy in callers:

1. **`cgroupv2`:** Combine `internal/nslinux/cgroup.go` (injectable
   `Hierarchy`, `/proc/swaps` probing) with container cgroup knobs (`io.max`,
   `cpuset`, `Unified`, `inotify` events). Callers retain their own swap policy
   (`sandbox` enforces `memory.swap.max = 0` / `ErrSwapUnaccounted`).
2. **`seccomp` and `archguard`:** Emit raw `[]unix.SockFilter` classic BPF
   directly over `stdlib` plus `golang.org/x/sys/unix` (dropping
   `elastic/go-seccomp-bpf` and `golang.org/x/net/bpf` while preserving
   `internal/nslinux/{seccomp,archguard}.go`'s hardened `TSYNC` non-zero `r1`
   check and 32-bit `int 0x80` / x32 ABI guard).
3. **`cap` and `hardening`:** Share `internal/nslinux/hardening.go` plus
   pure-Go `capset`/`prctl` (`no_new_privs`, `PR_SET_DUMPABLE`,
   ambient/bounding/effective sets, capability name mapping).
4. **`landlock`:** Share `internal/nslinux/landlock.go` ABI probing and
   ruleset application.
5. **`pivot` and `mount`:** Share `internal/nslinux/mount.go` (`pivot_root`,
   private mount propagation, read-only bind-remount hardening).

`sandbox`'s public cross-platform contract (`docs/specs/sandbox.md`) remains
unchanged.
