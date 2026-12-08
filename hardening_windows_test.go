//go:build windows

package sandbox

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func specOf(sb Sandbox) Spec         { return sb.(*windowsSandbox).spec }
func sampleTransientProbeErr() error { return windows.ERROR_TOO_MANY_OPEN_FILES }

// TestWindowsBoundsOverflowRefused verifies that newBounds rejects
// overflowing CPUSeconds and MaxProcs > math.MaxUint32 with
// ErrUndeliverable.
func TestWindowsBoundsOverflowRefused(t *testing.T) {
	if _, err := newBounds(Limits{CPUSeconds: math.MaxUint64}); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("newBounds(CPUSeconds=MaxUint64) = %v, want ErrUndeliverable", err)
	}
	if _, err := newBounds(Limits{MaxProcs: uint64(math.MaxUint32) + 1}); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("newBounds(MaxProcs=MaxUint32+1) = %v, want ErrUndeliverable", err)
	}
}

// TestWindowsProbeHostHonorsCancelledContext verifies that probeHost
// checks ctx before creating AppContainer profiles or processes.
func TestWindowsProbeHostHonorsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := probeHost(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("probeHost(cancelled) = %v, want context.Canceled", err)
	}
}

// TestWindowsNULByteReturnsUndeliverable verifies that NUL bytes and empty
// strings in environment entries fail with ErrUndeliverable rather than
// truncating subsequent entries.
func TestWindowsNULByteReturnsUndeliverable(t *testing.T) {
	if _, err := envBlock([]string{"BAD=a\x00b"}); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("envBlock(NUL) = %v, want ErrUndeliverable", err)
	}
	if _, err := envBlock([]string{"A=1", "", "B=2"}); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("envBlock(empty entry) = %v, want ErrUndeliverable", err)
	}
}

// TestWindowsBlockingStdinDoesNotHangWait verifies that Wait returns
// promptly even when Spec.Stdin is an arbitrary io.Reader that remains
// blocked forever.
func TestWindowsBlockingStdinDoesNotHangWait(t *testing.T) {
	pr, pw := io.Pipe()

	spec, out := payload("hello")
	spec.Stdin = pr
	sb, err := New(spec)
	if err != nil {
		pr.Close()
		pw.Close()
		t.Fatal(err)
	}
	// Register Destroy before closing the pipe so LIFO teardown closes
	// pr/pw first and unblocks Wait if this regression ever fires.
	defer sb.Destroy()
	defer pw.Close()
	defer pr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := sb.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	type waitResult struct {
		st  ExitStatus
		err error
	}
	done := make(chan waitResult, 1)
	go func() {
		st, werr := sb.Wait()
		done <- waitResult{st, werr}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Wait: %v", res.err)
		}
		if res.st.Code != 0 || facts(out.String())["hello"] != "world" {
			t.Fatalf("exit %+v, output %q", res.st, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Wait hung on blocking Spec.Stdin io.Reader")
	}
}

// TestWindowsAllowsSystem32SplitACEs verifies that allows() recognizes
// standard split-ACE ALL APPLICATION PACKAGES grants on System32 and
// that launching cmd.exe without a Root succeeds on the Windows OS row.
func TestWindowsAllowsSystem32SplitACEs(t *testing.T) {
	requireAppContainer(t)
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		t.Skip("SystemRoot unset")
	}
	sys32 := filepath.Join(systemRoot, "System32")
	sd, err := windows.GetNamedSecurityInfo(sys32, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", sys32, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL(%s): %v", sys32, err)
	}
	if !allows(dacl, readAccess, true) {
		t.Fatalf("allows(%s, readAccess, true) = false, want true", sys32)
	}
	if allows(dacl, writeAccess, true) {
		t.Fatalf("allows(%s, writeAccess, true) = true, want false", sys32)
	}

	sb, err := New(Spec{
		Exec:    filepath.Join(sys32, "cmd.exe"),
		Args:    []string{"/C", "exit", "0"},
		Network: true,
		MinTier: OS,
		Limits:  Limits{CPUSeconds: 30},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Destroy()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := sb.Start(ctx); err != nil {
		t.Fatalf("Start(cmd.exe): %v", err)
	}
	st, err := sb.Wait()
	if err != nil {
		t.Fatalf("Wait(cmd.exe): %v", err)
	}
	if st.Code != 0 {
		t.Fatalf("cmd.exe exit = %+v, want code 0", st)
	}
}

// TestWindowsAllowsSDDLMatrix verifies allows() and expandFileMask across
// split ACEs, DENY precedence (ALL APPLICATION PACKAGES and Everyone),
// NO_PROPAGATE_INHERIT_ACE, partial inheritance, and generic mask expansion.
func TestWindowsAllowsSDDLMatrix(t *testing.T) {
	if got := expandFileMask(windows.GENERIC_READ); got&windows.FILE_GENERIC_READ != windows.FILE_GENERIC_READ {
		t.Fatalf("expandFileMask(GENERIC_READ) = %#x, missing FILE_GENERIC_READ", got)
	}
	if got := expandFileMask(windows.GENERIC_WRITE); got&windows.FILE_GENERIC_WRITE != windows.FILE_GENERIC_WRITE {
		t.Fatalf("expandFileMask(GENERIC_WRITE) = %#x, missing FILE_GENERIC_WRITE", got)
	}
	if got := expandFileMask(windows.GENERIC_EXECUTE); got&windows.FILE_GENERIC_EXECUTE != windows.FILE_GENERIC_EXECUTE {
		t.Fatalf("expandFileMask(GENERIC_EXECUTE) = %#x, missing FILE_GENERIC_EXECUTE", got)
	}
	if got := expandFileMask(windows.GENERIC_ALL); got&writeAccess != writeAccess {
		t.Fatalf("expandFileMask(GENERIC_ALL) = %#x, missing writeAccess", got)
	}

	cases := []struct {
		name    string
		sddl    string
		access  windows.ACCESS_MASK
		inherit bool
		want    bool
	}{
		{
			name:    "split System32-style AC self + OICIIO generic",
			sddl:    "D:(A;;FRFX;;;AC)(A;OICIIO;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    true,
		},
		{
			name:    "preceding AC self deny blocks read",
			sddl:    "D:(D;;FR;;;AC)(A;OICI;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "preceding Everyone self deny blocks read",
			sddl:    "D:(D;;FR;;;WD)(A;OICI;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "preceding Everyone CIIO deny blocks dir inherit",
			sddl:    "D:(D;CIIO;FR;;;WD)(A;;FRFX;;;AC)(A;OICIIO;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "preceding Everyone OIIO deny blocks file inherit",
			sddl:    "D:(D;OIIO;FX;;;WD)(A;;FRFX;;;AC)(A;OICIIO;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "preceding OIIO deny does not block non-inheriting check",
			sddl:    "D:(D;OIIO;FR;;;WD)(A;;FRFX;;;AC)",
			access:  readAccess,
			inherit: false,
			want:    true,
		},
		{
			name:    "non-canonical allow before deny still grants already-allowed bits",
			sddl:    "D:(A;OICI;GRGX;;;AC)(D;OICI;GRGX;;;WD)",
			access:  readAccess,
			inherit: true,
			want:    true,
		},
		{
			name:    "NO_PROPAGATE_INHERIT_ACE rejected when inherit=true",
			sddl:    "D:(A;OICINP;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "NO_PROPAGATE_INHERIT_ACE accepted for self when inherit=false",
			sddl:    "D:(A;OICINP;GRGX;;;AC)",
			access:  readAccess,
			inherit: false,
			want:    true,
		},
		{
			name:    "CI-only inheritance rejected when inherit=true",
			sddl:    "D:(A;CI;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "OI-only inheritance rejected when inherit=true",
			sddl:    "D:(A;OI;GRGX;;;AC)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
		{
			name:    "CI-only accepted when inherit=false",
			sddl:    "D:(A;CI;GRGX;;;AC)",
			access:  readAccess,
			inherit: false,
			want:    true,
		},
		{
			name:    "GENERIC_ALL covers writeAccess",
			sddl:    "D:(A;OICI;GA;;;AC)",
			access:  writeAccess,
			inherit: true,
			want:    true,
		},
		{
			name:    "Everyone allow without AC allow fails closed",
			sddl:    "D:(A;OICI;GRGX;;;WD)",
			access:  readAccess,
			inherit: true,
			want:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("SecurityDescriptorFromString(%q): %v", tc.sddl, err)
			}
			dacl, _, err := sd.DACL()
			if err != nil {
				t.Fatalf("DACL(%q): %v", tc.sddl, err)
			}
			if got := allows(dacl, tc.access, tc.inherit); got != tc.want {
				t.Fatalf("allows(%q, %#x, inherit=%v) = %v, want %v", tc.sddl, tc.access, tc.inherit, got, tc.want)
			}
		})
	}
}
