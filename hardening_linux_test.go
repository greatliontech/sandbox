//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/greatliontech/sandbox/internal/nslinux"
)

func specOf(sb Sandbox) Spec         { return sb.(*linuxSandbox).spec }
func sampleTransientProbeErr() error { return syscall.EMFILE }

// TestLinuxConcurrentStatsAndDestroyRace exercises concurrent Stats(),
// Destroy(), and Wait() on a bounded sandbox (cgroup-backed where
// available) under -race.
func TestLinuxConcurrentStatsAndDestroyRace(t *testing.T) {
	requireTree(t)
	sb, err := New(Spec{
		Exec:   "/world",
		Args:   []string{"sleep"},
		Root:   worldTree,
		Limits: Limits{MemoryBytes: 128 << 20, MaxProcs: 64},
	})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = sb.Stats()
			}
		}
	}()

	waitCh := make(chan error, 1)
	go func() {
		_, werr := sb.Wait()
		waitCh <- werr
	}()

	time.Sleep(50 * time.Millisecond)
	if err := sb.Destroy(); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("Destroy: %v", err)
	}
	if err := <-waitCh; err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("Wait: %v", err)
	}
	close(stop)
	wg.Wait()
}

// TestLinuxSmallMaxFilesOnOSRow verifies that RLIMIT_NOFILE is applied
// late (after Landlock rule opens and pids.max writes) so a small valid
// MaxFiles limit succeeds on the OS row and actually reaches the payload.
func TestLinuxSmallMaxFilesOnOSRow(t *testing.T) {
	requireTree(t)
	if _, err := nslinux.LandlockABI(); err != nil {
		t.Skipf("Landlock unavailable: %v", err)
	}
	defer func(prev *hostFacts) { hostOverride = prev }(hostOverride)
	abi, _ := nslinux.LandlockABI()
	hostOverride = &hostFacts{
		namespaces:  errors.New("forced os row"),
		netns:       errors.New("forced os row"),
		landlockABI: abi,
	}

	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/world",
		Args:   []string{"nofile"},
		Root:   worldTree,
		Limits: Limits{MaxFiles: 8},
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("OS row Start with MaxFiles=8 failed: %v", err)
	}
	if sb.Tier() != OS {
		t.Fatalf("Tier = %v, want OS", sb.Tier())
	}
	es, err := sb.Wait()
	if err != nil || es.Code != 0 || !strings.Contains(out.String(), "nofile=8/8") {
		t.Fatalf("Wait = %+v, %v (out=%q), want exit 0 with nofile=8/8", es, err, out.String())
	}
}

// TestLinuxLargeInitConfigDoesNotDeadlock verifies that an init config
// exceeding the 64 KiB Linux pipe buffer streams cleanly through both
// launchInit and supervised Strong's stage-2 pipe without deadlocking
// or truncating environment variables or arguments.
func TestLinuxLargeInitConfigDoesNotDeadlock(t *testing.T) {
	requireTree(t)
	bigEnv := strings.Repeat("x", 96<<10)
	bigArg := strings.Repeat("y", 72<<10)
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/world",
		Args:   []string{"check-big", bigArg},
		Root:   worldTree,
		Env:    []string{"BIG_PAYLOAD=" + bigEnv},
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)
	es, err := sb.Wait()
	if err != nil || es.Code != 0 {
		t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
	}
	f := facts(out.String())
	if f["big-env"] != strconv.Itoa(len(bigEnv)) || f["big-arg"] != strconv.Itoa(len(bigArg)) {
		t.Fatalf("large config facts = %v, want big-env=%d big-arg=%d", f, len(bigEnv), len(bigArg))
	}
}

// TestLinuxX32SyscallKilled verifies that on amd64, an x32-ABI syscall
// (nr | 0x40000000 under AUDIT_ARCH_X86_64) is killed by SIGSYS by
// LoadArchGuard rather than returning ENOSYS or bypassing seccomp.
func TestLinuxX32SyscallKilled(t *testing.T) {
	requireTree(t)
	if runtime.GOARCH != "amd64" {
		t.Skip("the x32 ABI stub is amd64 assembly")
	}
	tree := worldFixture(t)
	build := exec.Command("go", "build", "-o", filepath.Join(tree, "abiswitch"), "./testdata/abiswitch")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building abiswitch: %v\n%s", err, out)
	}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/abiswitch",
		Args:   []string{"x32"},
		Root:   tree,
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	es, err := sb.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if !strings.Contains(out.String(), "alive") || !es.Signaled || es.Signal != syscall.SIGSYS {
		t.Fatalf("x32 syscall ended %+v with output %q, want native run then death by SIGSYS", es, out.String())
	}
}

// TestLinuxCheckELFRejectsX32 verifies that on amd64, checkELF refuses
// an x32 ELF (EM_X86_64 with ELFCLASS32).
func TestLinuxCheckELFRejectsX32(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("x32 ELF check is amd64-specific")
	}
	// Minimal valid 32-bit little-endian ELF header with e_machine = EM_X86_64.
	var hdr [52]byte
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = byte(elf.ELFCLASS32)
	hdr[5] = byte(elf.ELFDATA2LSB)
	hdr[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(hdr[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(hdr[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(hdr[40:42], 52) // e_ehsize

	p := filepath.Join(t.TempDir(), "x32.elf")
	if err := os.WriteFile(p, hdr[:], 0o755); err != nil {
		t.Fatal(err)
	}
	err := checkELF(p, false)
	if err == nil || !strings.Contains(err.Error(), "ELFCLASS32") {
		t.Fatalf("checkELF(x32) = %v, want rejection naming ELFCLASS32", err)
	}
}

// TestLinuxCPUSecondsOverflowRefused verifies that selectBounds refuses
// overflowing CPUSeconds with ErrUndeliverable.
func TestLinuxCPUSecondsOverflowRefused(t *testing.T) {
	_, err := selectBounds(context.Background(), Limits{CPUSeconds: math.MaxUint64}, nslinux.DefaultHierarchy())
	if !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("selectBounds(MaxUint64) = %v, want ErrUndeliverable", err)
	}
}

// TestLinuxDefensiveSpecSliceCloning verifies mutating Spec slices after
// New does not alter the sandboxed payload's environment or arguments.
func TestLinuxDefensiveSpecSliceCloning(t *testing.T) {
	requireTree(t)
	env := []string{"SANDBOX_CLONE_CHECK=original"}
	args := []string{"probe"}
	grants := []PathGrant{{Path: worldTree, Access: ReadOnly}}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:       "/world",
		Args:       args,
		Env:        env,
		Root:       worldTree,
		PathGrants: grants,
		Stdout:     &out,
		Stderr:     &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	env[0] = "SANDBOX_CLONE_CHECK=mutated"
	args[0] = "sleep"
	grants[0].Access = ReadWrite
	ls := sb.(*linuxSandbox)
	if ls.spec.Env[0] != "SANDBOX_CLONE_CHECK=original" || ls.spec.Args[0] != "probe" || ls.spec.PathGrants[0].Access != ReadOnly {
		t.Fatalf("New did not clone Spec slices: env=%v args=%v grants=%+v", ls.spec.Env, ls.spec.Args, ls.spec.PathGrants)
	}
	args2 := []string{"probe"}
	sb2, err := New(Spec{Exec: "/world", Args: args2, Env: []string{"K=V"}, Root: worldTree, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	args2[0] = "sleep"
	startOrSkip(t, sb2)
	es, err := sb2.Wait()
	if err != nil || es.Code != 0 {
		t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
	}
}
