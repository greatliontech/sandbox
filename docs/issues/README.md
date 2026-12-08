# Issues

Tracked deferrals carrying a `Lands:` trigger. On resolution, the
load-bearing rationale is promoted into a kept-current artifact and the
issue file deleted (git holds history).

| Issue | Summary | Lands |
|---|---|---|
| [rows-campaign](rows-campaign.md) | The darwin and windows chunks closed without a completed campaign over their Linux-reachable deltas, so their survivors remain undispositioned | `gomutant run --changed 3b0c5f8` completed and dispositioned |
| [shared-linux-isolation-primitives](shared-linux-isolation-primitives.md) | `internal/nslinux` (`cgroupv2`, `seccomp`/`archguard`, `cap`/`hardening`, `landlock`, `pivot`/mount) duplicates isolation primitives needed across sibling Linux runtimes | Next cross-repo isolation-primitives extraction pass (rescheduled past single-repo v0.10 hardening) |
