# Issues

Tracked deferrals carrying a `Lands:` trigger. On resolution, the
load-bearing rationale is promoted into a kept-current artifact and the
issue file deleted — git holds history.

| Issue | Summary | Lands |
|---|---|---|
| [rows-campaign](rows-campaign.md) | the darwin and windows chunks closed without a completed campaign over their Linux-reachable deltas; their survivors are undispositioned | `gomutant run --changed 3b0c5f8` completed and dispositioned |
| [shared-linux-isolation-primitives](shared-linux-isolation-primitives.md) | `internal/nslinux` (`cgroupv2`, `seccomp`/`archguard`, `cap`/`hardening`, `landlock`, `pivot`/mount) duplicates isolation mechanisms needed by `container` and `overseer` | next cross-repo isolation-primitives extraction pass coordinated across `sandbox` and `container` (rescheduled past single-repo v0.10 hardening) |
