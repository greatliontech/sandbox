//go:build linux || darwin || windows

package sandbox

import (
	"fmt"
	"math"
	"time"
)

// maxCPUSeconds is the largest Limits.CPUSeconds representable as a
// positive time.Duration (and, on Windows, as a Job Object 100ns tick
// count without int64 overflow).
const maxCPUSeconds uint64 = math.MaxInt64 / uint64(time.Second)

// checkCPUSeconds refuses a CPUSeconds bound that would overflow
// time.Duration or native tick counts.
func checkCPUSeconds(cpu uint64) error {
	if cpu > maxCPUSeconds {
		return undeliverablef("CPUSeconds %d exceeds maximum representable bound (%d)", cpu, maxCPUSeconds)
	}
	return nil
}

// refuseTargetedGrants refuses any PathGrant carrying an explicit
// Target on a row without mount namespaces to present Root at "/".
func refuseTargetedGrants(spec Spec, undeliverable func(what string) error) error {
	for _, g := range spec.PathGrants {
		if g.Target != "" {
			return undeliverable(fmt.Sprintf("cannot place grant %s at target %s: has no mount namespace to present Root at /", g.Path, g.Target))
		}
	}
	return nil
}

// minimalRefuses names the intent the Minimal row cannot deliver on
// any platform: its mechanism set is bounds alone, so it refuses
// every intent only a security boundary delivers — a targeted grant,
// a Root, a hostname, a denied network, a read-only grant — and a Spec
// stating no limits, which would leave the row nothing to apply
// (sandbox never bare-execs). undeliverable spells the row's refusal.
func minimalRefuses(spec Spec, undeliverable func(what string) error) error {
	if err := refuseTargetedGrants(spec, undeliverable); err != nil {
		return err
	}
	switch {
	case spec.Root != "":
		return undeliverable("cannot restrict the world to a Root")
	case spec.Hostname != "":
		return undeliverable("presents no hostname")
	case spec.AsInit:
		return undeliverable("has no PID namespace to run as PID 1")
	case !spec.Network:
		return undeliverable("cannot deny the network: Network must be granted to run on it")
	}
	for _, g := range spec.PathGrants {
		if g.Access == ReadOnly {
			return undeliverable(fmt.Sprintf("cannot make grant %s read-only", g.Path))
		}
	}
	if spec.Limits == (Limits{}) {
		return undeliverable("applies bounds only, and none were stated: sandbox never bare-execs")
	}
	return nil
}
