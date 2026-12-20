# sandbox

A pure-Go, cross-platform library that launches **one process in an
OS-enforced sandbox**.

[![Go Reference](https://pkg.go.dev/badge/github.com/greatliontech/sandbox.svg)](https://pkg.go.dev/github.com/greatliontech/sandbox)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`sandbox` is deliberately **create-only**: it always builds a fresh isolated
environment and executes one process inside it rather than joining a running
container. Avoiding single-threaded `setns` keeps the library **100% pure Go**
(zero cgo) on Linux, macOS, and Windows.

The authoritative contract (identity, tier ladder, world resolution, lifetime
ties, and resource accounting) lives in
[`docs/specs/sandbox.md`](docs/specs/sandbox.md).

## Isolation Tiers

Each platform probes host capabilities and selects the strongest isolation row
it can enforce, reporting the achieved tier via `Sandbox.Tier()`. Callers set
`Spec.MinTier` to refuse weaker hosts (`ErrWeakerThanRequired` / `*TierError`),
and any intent the selected row cannot deliver is refused with
`ErrUndeliverable`. Callers can inspect `Reach` ahead of time to see which row
the host will select.

| Tier | Meaning |
|---|---|
| `Strong` | Kernel-enforced namespace boundary (Linux user, mount, PID, IPC, UTS, and optional net namespaces, pivoted read-only root or read-only private host mount tree with isolated `/proc` and minimal `/dev`, capability drop, arch-guarded seccomp, `no_new_privs`, cgroup v2 or rlimits) |
| `OS` | OS-policy security boundary with writes confined to `ReadWrite` grants and `RuntimeDir` with or without `Root` (Linux Landlock, macOS Seatbelt `sandbox-exec`, Windows AppContainer + Job Object) |
| `Minimal` | Resource bounds with reported accounting (`cgroups`, `rlimits`, Windows Job Object, or macOS watchdog) and **no security boundary** (requires at least one limit and `Network: true`) |
| `None` | Floor value for `Spec.MinTier` only (accepts any row, never reported by any backend) |

## Installation

```sh
go get github.com/greatliontech/sandbox
```

## Quick Start (Linux and macOS)

```go
package main

import (
	"bytes"
	"context"
	"fmt"
	"log"

	"github.com/greatliontech/sandbox"
)

func main() {
	var out bytes.Buffer
	sb, err := sandbox.New(sandbox.Spec{
		Exec:    "/bin/sh",
		Args:    []string{"-c", "echo hello-from-sandbox"},
		MinTier: sandbox.OS,
		Limits: sandbox.Limits{
			MemoryBytes: 64 << 20,
			CPUSeconds:  5,
		},
		Stdout: &out,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Destroy()

	if err := sb.Start(context.Background()); err != nil {
		log.Fatal(err)
	}
	es, err := sb.Wait()
	if err != nil {
		log.Fatal(err)
	}
	stats, _ := sb.Stats()
	fmt.Printf("exit=%d tier=%s accounting=%s output=%q\n", es.Code, sb.Tier(), stats.Accounting, out.String())
}
```

## Platform Backends

| `GOOS` | Mechanism | Target Tier | Fallback |
|---|---|---|---|
| `linux` | Create-only namespaces (`SysProcAttr` clone) + UID/GID map + `pivot_root` read-only root (or read-only private host mount tree when `Root` is empty) + isolated `/proc` and minimal `/dev` + path grants + capability drop + arch-guarded seccomp + `no_new_privs` + cgroup v2 or rlimit bounds | `Strong` | `OS` (Landlock read/exec world + `ReadWrite` grant allowlist + socket deny, static entrypoints under `Root`) or `Minimal` (bounds only) |
| `darwin` | `sandbox-exec` SBPL profile (deny-default over `system.sb` under `Root` with Mach-O substrate/image-relative check; read-only host `(deny file-write*)` with `ReadWrite` grant allowlist when `Root` is empty) + rlimits + `WatchdogInterval` process-group watchdog | `OS` | `Minimal` (rlimits + watchdog only) |
| `windows` | Per-run AppContainer profile + ACL grants + Job Object (`KILL_ON_JOB_CLOSE`, memory and active-process caps, CPU watchdog) | `OS` | `Minimal` (Job Object only) |
| other | — | — | `ErrUnsupported` |

## Testing and Spike

```sh
go run ./cmd/spike      # runs /bin/sh in fresh Linux PID/UTS/NET/IPC/user namespaces
go test -race ./...     # runs unit and live isolation tests (skips missing host capabilities)
```

On Linux, `SANDBOX_TEST_REQUIRE_USERNS=1`, `SANDBOX_TEST_REQUIRE_LANDLOCK=1`,
and `SANDBOX_TEST_REQUIRE_CGROUPS=1` turn capability skips into hard failures
(as run in CI under `systemd-run --user --scope -p Delegate=yes`).

## Documentation

- **Authoritative specification:** [`docs/specs/sandbox.md`](docs/specs/sandbox.md)
- **Architecture:** [`docs/architecture.md`](docs/architecture.md)
- **Contributing:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Security policy:** [`SECURITY.md`](SECURITY.md)

## License

Apache-2.0. See [`LICENSE`](LICENSE).
