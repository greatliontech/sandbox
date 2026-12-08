// Package nslinux is the Linux mechanism layer beneath the sandbox
// backend: fail-loud verbs over the mount table, process hardening,
// seccomp, Landlock, and cgroup v2, composed into worlds by the backend
// above.
//
// Verbs, not policy: nothing here decides what a sandbox looks like.
// Each verb applies one kernel operation whole and reports failure
// rather than approximating. The backend's all-or-nothing delivery
// contract (docs/specs/sandbox.md) is only as strong as the verbs
// beneath it, so no verb has a best-effort path. Kernel preconditions
// are documented per verb, and the package assumes the cgroup v2 unified
// hierarchy throughout.
package nslinux
