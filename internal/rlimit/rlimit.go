//go:build linux || darwin

// Package rlimit applies POSIX resource limits to the calling process
// on the way to an exec: the bounds a sandbox's init applies to
// itself for the payload to inherit.
package rlimit

import (
	"fmt"
	"syscall"
)

// Limit is one POSIX resource limit to apply. The JSON tags pin the
// wire keys for callers that serialize limits across a re-exec, so a
// field rename cannot silently change their protocol.
type Limit struct {
	Resource int    `json:"resource"` // unix.RLIMIT_*
	Cur      uint64 `json:"cur"`
	Max      uint64 `json:"max"`
}

// Set applies each limit to the calling process, failing on the first
// that cannot be applied. Raising a hard limit requires privilege;
// lowering never does. The applications go through syscall.Setrlimit,
// not x/sys: the Go runtime remembers the original RLIMIT_NOFILE and
// re-applies it immediately before every exec unless the stdlib's own
// Setrlimit clears that tracking — an applied bound must survive the
// exec it precedes. That clearing is process-wide, which is the other
// reason this verb belongs on the immediate pre-exec path: a
// long-lived caller applying a NOFILE limit here also changes what its
// later os/exec children inherit.
func Set(limits []Limit) error {
	rl, errno := SetRaw(limits)
	if errno != 0 {
		return fmt.Errorf("setrlimit resource %d to %d/%d: %w", rl.Resource, rl.Cur, rl.Max, errno)
	}
	return nil
}

// SetRaw applies each limit via syscall.Setrlimit without allocating on
// failure, returning the failing Limit and non-zero syscall.Errno so immediate
// pre-exec callers can report refusals after RLIMIT_AS is active without
// triggering Go heap allocations.
func SetRaw(limits []Limit) (Limit, syscall.Errno) {
	var lim syscall.Rlimit
	for _, rl := range limits {
		lim.Cur, lim.Max = rl.Cur, rl.Max
		if err := syscall.Setrlimit(rl.Resource, &lim); err != nil {
			if errno, ok := err.(syscall.Errno); ok && errno != 0 {
				return rl, errno
			}
			return rl, syscall.EINVAL
		}
	}
	return Limit{}, 0
}
