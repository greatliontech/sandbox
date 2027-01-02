# Architecture

`sandbox` launches one process inside an OS-enforced sandbox using pure Go on
Linux, macOS, and Windows (returning `ErrUnsupported` on other operating
systems). Its observable contract is defined in
[`docs/specs/sandbox.md`](specs/sandbox.md).

## Design Principles

- **Create-only pure Go:** Every `Start` builds a fresh isolated environment
  and executes one process into it. Never joining an existing namespace avoids
  single-threaded `setns` constraints and eliminates cgo on all platforms.
- **Explicit tier ladder with fail-closed delivery:** Each platform selects
  the highest isolation row (`Strong` > `OS` > `Minimal`) the host supports
  via live probes (`Reach` / `Start`). Callers set `Spec.MinTier` to refuse
  weaker hosts (`ErrWeakerThanRequired` / `*TierError`), and any intent a row
  cannot deliver is refused (`ErrUndeliverable`) rather than silently omitted.
- **Bounded means bounded:** Resource limits (`Limits`) map to the strongest
  native accounting on each platform and report both `Stats.Accounting` and
  bound-enforcement counters (`MemoryKills`, `ForksRefused`, `CPUKills`,
  `ProcessKills`).

## Isolation Ladder

| Platform | `Strong` | `OS` | `Minimal` |
|---|---|---|---|
| **Linux** | User, mount, PID, IPC, UTS, and optional net namespaces (`setsid`), `pivot_root` read-only root (staging missing `/proc`, `/dev`, and `PathGrant.Target` mountpoints in memory without mutating `Root`, or read-only private host mount tree when `Root` is empty) + isolated read-only `/proc` and minimal `/dev` + grants, cap drop, arch-guarded seccomp, `no_new_privs`, PID-1 orphan-reaping supervisor spawning payload in its own session and cgroup by default (or direct PID-1 exec under `Spec.AsInit`), cgroup v2 or rlimits | Landlock filesystem allowlist (`Root` or `/` read/exec + 5 `/dev` pseudo-devices read/write + grants; plus ABI 6 IPC scoping and ABI 4 supplementary TCP restriction), arch-guarded seccomp (socket/network denial, syscall deny list, foreign-ABI kill), `no_new_privs`, static entrypoints under `Root` (dynamic binaries/scripts allowed when `Root` is empty), cgroup v2 or rlimits | Cgroup v2 or rlimits only (requires at least one limit and `Network: true`, refuses `Root`/`Hostname`/`AsInit`/targeted or read-only grants) |
| **macOS** | — | `sandbox-exec` SBPL profile (deny-default over `system.sb` under `Root` with substrate/image-relative Mach-O check; read-only host `(deny file-write*)` allowlisting `ReadWrite` grants, `RuntimeDir`, and standard `/dev` character devices when `Root` is empty), rlimits + `WatchdogInterval` process-group watchdog | Rlimits + watchdog only |
| **Windows** | — | Per-run AppContainer profile + ACL grants + Job Object (`KILL_ON_JOB_CLOSE`, memory/process limits, CPU watchdog) | Job Object only (caller-user process, escapable) |

Other operating systems implement no isolation row and return `ErrUnsupported`
from `New` and `Reach` (`sandbox_other.go`).

## Package Layout

- **Root (`github.com/greatliontech/sandbox`):**
  - `sandbox.go`, `doc.go`, `outcome.go`, `env.go`, `rows.go`, `world.go`:
    Public contract types (`Spec`, `Sandbox`, `Isolation`, `Limits`, `Stats`,
    `TierError`, `New`, `Reach`), portable spelling validation, CPU-bound
    overflow checks (`checkCPUSeconds`), and shared row-refusal and
    world-resolution rules.
  - `reexec.go`, `exec_*.go`, `probe*.go`, `world_unix.go`: Self-re-exec helper
    protocol for Linux/macOS isolation setup, zero-allocation pre-exec payload
    preparation and `execve` handoff (`exec_linux.go`, `exec_darwin.go`),
    cached host capability probes, and shared Unix in-tree symlink resolution
    (`world_unix.go`, `//go:build linux || darwin`).
  - `sandbox_linux.go`, `rows_linux.go`, `world_linux.go`,
    `bounds_linux.go`, `hardening_linux.go`: Linux `Strong`, `OS` (Landlock +
    seccomp), and `Minimal` rows, mount-table resolution, and cgroup/rlimit
    accounting.
  - `sandbox_darwin.go`, `rows_darwin.go`, `world_darwin.go`,
    `bounds_darwin.go`, `macho_darwin.go`: macOS Seatbelt SBPL profile
    generation, Mach-O dependency verification, and pure-Go `SYS_PROC_INFO`
    (`proc_info`) watchdog.
  - `sandbox_windows.go`, `rows_windows.go`, `world_windows.go`,
    `bounds_windows.go`: Windows AppContainer lifecycle, volume/lineage grant
    resolution, and Job Object bounds/accounting (with native overflow checks).
  - `sandbox_other.go`: Explicit `ErrUnsupported` fallback for unsupported
    platforms.
- **`internal/nslinux` (Linux-only):** Fail-loud kernel mechanism verbs for
  mounts (`pivot_root`, private propagation, read-only subtree remount,
  `mountinfo` parsing), cgroup v2 placement/limits/events, Landlock ABI
  probing/application, capability dropping, `no_new_privs`, and arch-guarded
  classic-BPF seccomp filters.
- **`internal/rlimit` (`linux || darwin`):** Thin `setrlimit` wrapper routed
  through stdlib `syscall.Setrlimit` rather than `golang.org/x/sys/unix` so
  the Go runtime clears its saved `RLIMIT_NOFILE` restoration before
  `syscall.Exec`.
- **`internal/testdemand`:** Test helper gating required host capabilities via
  `SANDBOX_TEST_REQUIRE_*` environment variables in CI.
- **`cmd/spike`:** Minimal Linux demonstration binary running `/bin/sh` in
  fresh namespaces.
