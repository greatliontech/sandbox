// Package sandbox launches a single process in an OS-enforced sandbox.
//
// It is deliberately create-only: it always creates a fresh isolated
// environment and executes one process inside it rather than joining an
// existing container. Because namespace creation happens at clone time
// without single-threaded setns calls, the library stays 100% pure Go on
// every supported platform.
//
// The package exposes one cross-platform contract in docs/specs/sandbox.md.
// Each operating system delivers the strongest isolation row the host can
// enforce and reports the achieved tier via Sandbox.Tier, so callers never
// receive a silently weaker boundary than requested in Spec.MinTier.
//
// Re-exec: on Linux and macOS, Start and Reach re-exec the calling binary
// with a bare internal init environment so this package's init can take
// over inside the child process before invoking the payload (on macOS, a
// second stage runs inside Seatbelt). Every package init in the calling
// binary runs in that child before takeover, so consumer init functions
// must avoid side effects that assume host state or fail in a bare,
// restricted environment (see docs/specs/sandbox.md, Re-exec). Windows
// creates the target process directly via CreateProcessW without
// re-execing the caller binary.
package sandbox
