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
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		t.Skip("SystemRoot unset")
	}
	cmdExe := filepath.Join(systemRoot, "System32", "cmd.exe")
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	sb, err := New(Spec{
		Exec:    cmdExe,
		Args:    []string{"/C", "exit", "0"},
		Network: true,
		Stdin:   pr,
		Limits:  Limits{MemoryBytes: 256 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := sb.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, werr := sb.Wait()
		done <- werr
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Wait hung on blocking Spec.Stdin io.Reader")
	}
}
