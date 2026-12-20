# Security Policy

## Reporting a Vulnerability

Please do **not** report security vulnerabilities (such as sandbox escapes,
path-grant or symlink-confinement bypasses, seccomp/Landlock/Seatbelt/AppContainer
policy flaws, resource-bound bypasses, or privilege escalation bugs) through
public GitHub issues.

Report vulnerabilities privately through GitHub's
[Private Vulnerability Reporting](https://github.com/greatliontech/sandbox/security/advisories/new)
for this repository. Include:

- The affected commit or version tag, OS, kernel/platform version, and
  architecture
- The `Spec`, isolation tier reached (`Sandbox.Tier()`), and reproduction steps
- Observed behavior versus the contract in
  [`docs/specs/sandbox.md`](docs/specs/sandbox.md)

## Security Boundaries

- **Tier contract:** `MinTier: None` accepts any available row, including
  `Minimal` (which provides resource bounds only and **no security boundary**).
  Callers requiring isolation must set `Spec.MinTier` to `sandbox.OS` or
  `sandbox.Strong`.
- **Write confinement vs. read isolation:** On every security-boundary tier
  (`Strong` and `OS`), filesystem writes outside explicit `ReadWrite`
  `PathGrants`, `RuntimeDir`, and standard pseudo-device I/O (plus the
  AppContainer's ephemeral per-run package directory on Windows) are always
  denied, even when `Spec.Root` is empty. When `Spec.Root` is empty on Linux
  `Strong`, Linux `OS`, and macOS `OS`, host files remain readable and
  executable (read-only throughout); callers requiring read confidentiality
  from host paths must also provide `Spec.Root`.
- **Re-exec `init()` rule (Linux and macOS):** `Start` and `Reach` re-exec the
  calling binary with an internal marker environment variable so `sandbox`'s
  `init()` can apply isolation before execing the payload. Consumer `init()`
  functions run in that child process before takeover and must not perform
  side effects that leak host state or depend on host resources.
- **Hardlinks and shared trees:** A read-only `Root` tree must not share
  writable hardlinks with granted paths or host directories. Callers supplying
  untrusted binaries or trees must keep grant targets disjoint.
- **Process lifetime ties:** On Linux `OS` and `Minimal` rows, cancellation
  kills the delegated cgroup when placed in one and otherwise the payload's
  process group (which a payload can detach from via `setsid`), while
  caller-`SIGKILL` reaches only the direct child via `Pdeathsig` unless
  running in a Linux `Strong` PID namespace. On macOS `OS` and `Minimal` rows,
  cancellation kills the process group (detachable via `setsid`) and caller
  death has no kernel parent-death tie. On Windows, both `OS` and `Minimal`
  use `KILL_ON_JOB_CLOSE` Job Objects, but only Windows `OS` (AppContainer)
  prevents the payload from escaping the Job Object, whereas Windows `Minimal`
  runs as the caller's user and can escape the job (for example via platform
  services or handle duplication).
