//go:build darwin

package sandbox

import (
	"errors"
	"math"
	"testing"
)

// TestDarwinCPUSecondsOverflowRefused pins that selectBounds rejects
// overflowing CPUSeconds with ErrUndeliverable.
func TestDarwinCPUSecondsOverflowRefused(t *testing.T) {
	if _, err := selectBounds(Limits{CPUSeconds: math.MaxUint64}); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("selectBounds(MaxUint64) = %v, want ErrUndeliverable", err)
	}
}

// TestDarwinSmallMaxFilesOnOSRow verifies that RLIMIT_NOFILE is applied
// in stage 2 (after sandbox-exec and Go runtime startup) so small valid
// MaxFiles values succeed on the OS row and actually reach the payload.
func TestDarwinSmallMaxFilesOnOSRow(t *testing.T) {
	spec, out := payload("rlimits")
	spec.Limits = Limits{MaxFiles: 12}
	sb, st := run(t, spec)
	if sb.Tier() != OS {
		t.Fatalf("Tier = %v, want OS", sb.Tier())
	}
	f := facts(out.String())
	if st.Code != 0 || f["nofile"] != "12" {
		t.Fatalf("exit %+v, facts %v; want exit 0 with nofile=12", st, f)
	}
}
