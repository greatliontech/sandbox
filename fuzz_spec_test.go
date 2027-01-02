//go:build linux || darwin || windows

package sandbox

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"testing"
)

func FuzzSpecValidation(f *testing.F) {
	f.Add("/bin/true", "/tmp", "", "box", "/tmp", "", uint8(0), uint8(0), uint64(0), false, false)
	f.Add("relative", "", "/root", "toolong"+string(make([]byte, 70)), "/g", "/mnt", uint8(1), uint8(1), uint64(1<<62), true, true)
	f.Add("/app", "", "/root", "", "/g", "/", uint8(2), uint8(1), uint64(10), true, false)
	f.Add("", "", "", "", "", "rel", uint8(99), uint8(99), uint64(10), true, false)
	f.Fuzz(func(t *testing.T, execPath, workDir, root, hostname, grantPath, grantTarget string, minTier, access uint8, cpuSec uint64, network, asInit bool) {
		if len(execPath)+len(workDir)+len(root)+len(hostname)+len(grantPath)+len(grantTarget) > 4<<10 {
			return
		}
		spec := Spec{
			Exec:     execPath,
			WorkDir:  workDir,
			Root:     root,
			Hostname: hostname,
			AsInit:   asInit,
			Network:  network,
			MinTier:  Isolation(minTier),
			Limits:   Limits{CPUSeconds: cpuSec},
		}
		if grantPath != "" || grantTarget != "" {
			spec.PathGrants = []PathGrant{{Path: grantPath, Target: grantTarget, Access: Access(access)}}
		}
		sb, newErr := New(spec)
		if spec.MinTier < None || spec.MinTier > Strong {
			if newErr == nil || !strings.Contains(newErr.Error(), "names no tier") {
				t.Fatalf("New(MinTier=%d) err = %v, want error containing %q", spec.MinTier, newErr, "names no tier")
			}
		} else if len(spec.PathGrants) > 0 && Access(access) != ReadOnly && Access(access) != ReadWrite {
			if newErr == nil || !strings.Contains(newErr.Error(), "has invalid Access") {
				t.Fatalf("New(Access=%d) err = %v, want error containing %q", access, newErr, "has invalid Access")
			}
		}
		if execPath == "" && newErr == nil {
			t.Fatal("New accepted empty Exec")
		}
		if newErr == nil && sb.Tier() != None {
			t.Fatalf("unstarted sandbox Tier() = %v, want None", sb.Tier())
		}

		spellErr := checkSpelling(spec)
		if len(hostname) > hostNameMax && !errors.Is(spellErr, ErrUndeliverable) {
			t.Fatalf("checkSpelling accepted %d-byte hostname", len(hostname))
		}
		if grantTarget != "" {
			badTarget := root == "" ||
				strings.ContainsRune(grantTarget, 0) ||
				!path.IsAbs(grantTarget) ||
				path.Clean(grantTarget) != grantTarget ||
				grantTarget == "/"
			if badTarget && !errors.Is(spellErr, ErrUndeliverable) {
				t.Fatalf("checkSpelling accepted invalid target %q (root=%q): %v", grantTarget, root, spellErr)
			}
		}
		cpuErr := checkCPUSeconds(cpuSec)
		if cpuSec > maxCPUSeconds && !errors.Is(cpuErr, ErrUndeliverable) {
			t.Fatalf("checkCPUSeconds(%d) = %v, want ErrUndeliverable", cpuSec, cpuErr)
		}
		if cpuSec <= maxCPUSeconds && cpuErr != nil {
			t.Fatalf("checkCPUSeconds(%d) unexpected error: %v", cpuSec, cpuErr)
		}

		undeliv := func(what string) error {
			return fmt.Errorf("%w: %s", ErrUndeliverable, what)
		}
		minErr := minimalRefuses(spec, undeliv)
		if (grantTarget != "" || root != "" || hostname != "" || asInit || !network || (len(spec.PathGrants) > 0 && Access(access) == ReadOnly) || spec.Limits == (Limits{})) && !errors.Is(minErr, ErrUndeliverable) {
			t.Fatalf("minimalRefuses failed to refuse undeliverable spec %+v: %v", spec, minErr)
		}
		tgtErr := refuseTargetedGrants(spec, undeliv)
		if (grantTarget != "") != errors.Is(tgtErr, ErrUndeliverable) {
			t.Fatalf("refuseTargetedGrants(grantTarget=%q) = %v", grantTarget, tgtErr)
		}
	})
}
