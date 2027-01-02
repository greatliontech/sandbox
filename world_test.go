//go:build linux || darwin || windows

package sandbox

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// treeFor lays out a tree for the resolution: an entrypoint, an
// "etc" directory, and the same name beside the tree on the host.
func treeFor(t *testing.T) string {
	t.Helper()
	tree := must(canonical(t.TempDir()))
	for _, d := range []string{filepath.Join(tree, "etc"), filepath.Join(filepath.Dir(tree), "etc")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tree, "payload"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	return tree
}

// TestWorkDirClampedAtTree pins the working directory delivered
// under a Root: the stated path's ".." is clamped at the tree, so
// the directory is the tree's own under that name, never the host's
// beside the tree.
func TestWorkDirClampedAtTree(t *testing.T) {
	tree := treeFor(t)
	w, err := resolveTree(Spec{Exec: "/payload", Root: tree, WorkDir: "/../etc"}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(tree, "etc"); w.hostWorkDir != want {
		t.Fatalf("hostWorkDir = %q, want %q", w.hostWorkDir, want)
	}
}

// TestRendezvousFileRefused pins a refusal every platform shares: a
// rendezvous directory that is no directory.
func TestRendezvousFileRefused(t *testing.T) {
	tree := treeFor(t)
	host := t.TempDir()
	rt := filepath.Join(host, "rt")
	if err := os.WriteFile(rt, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if grantsLandInTree {
		if err := os.MkdirAll(filepath.Join(tree, host), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, rt), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err := resolveTree(Spec{Exec: "/payload", Root: tree, RuntimeDir: rt}, func(string) error { return nil })
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "is not a directory") {
		t.Errorf("a rendezvous file: %v, want refused as no directory", err)
	}
}

// TestHardLinkedFileGrantRefused pins that on every platform a file
// granted under a Root must have only one name on the host so a
// hard link into the read-only tree cannot be overwritten.
func TestHardLinkedFileGrantRefused(t *testing.T) {
	tree := treeFor(t)
	host := t.TempDir()
	linked := filepath.Join(host, "linked")
	if err := os.WriteFile(linked, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(linked, filepath.Join(host, "other-name")); err != nil {
		t.Fatal(err)
	}
	if grantsLandInTree {
		if err := os.MkdirAll(filepath.Join(tree, host), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, linked), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err := resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: linked, Access: ReadWrite}}}, func(string) error { return nil })
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "names on the host") {
		t.Errorf("a hard-linked file grant: %v, want refused by its names", err)
	}
}

// TestNewValidation pins portable construction checks, defensive slice
// cloning, TierError formatting, pre-Start Stats parity, and CPUSeconds
// overflow rejection across all supported platforms.
func TestNewValidation(t *testing.T) {
	if KillExitCode != 137 {
		t.Fatalf("KillExitCode = %d, want 137", KillExitCode)
	}
	if _, err := New(Spec{}); err == nil || !strings.Contains(err.Error(), "Spec.Exec is required") {
		t.Fatalf("New(empty Exec) = %v, want Spec.Exec required", err)
	}
	for _, bad := range []Isolation{None - 1, Strong + 1} {
		if _, err := New(Spec{Exec: "/bin/sh", MinTier: bad}); err == nil || !strings.Contains(err.Error(), "MinTier") {
			t.Fatalf("New(MinTier=%d) = %v, want MinTier error", bad, err)
		}
	}
	for _, bad := range []Access{ReadOnly - 1, ReadWrite + 1} {
		if _, err := New(Spec{Exec: "/bin/sh", PathGrants: []PathGrant{{Path: "/tmp", Access: bad}}}); err == nil || !strings.Contains(err.Error(), "Access") {
			t.Fatalf("New(Access=%d) = %v, want invalid Access error", bad, err)
		}
	}
	if ReadOnly.String() != "read-only" || ReadWrite.String() != "read-write" || Access(99).String() != "unknown" {
		t.Fatalf("unexpected Access.String(): %q %q %q", ReadOnly, ReadWrite, Access(99))
	}

	// TierError without Lacking must not format empty parentheses.
	te := &TierError{Reached: OS, Required: Strong}
	if strings.Contains(te.Error(), "()") {
		t.Fatalf("TierError with empty Lacking formatted empty parens: %q", te.Error())
	}
	teWith := &TierError{Reached: Minimal, Required: Strong, Lacking: []string{"namespaces: EPERM"}}
	if !strings.Contains(teWith.Error(), "(namespaces: EPERM)") {
		t.Fatalf("TierError with Lacking = %q", teWith.Error())
	}

	// New must defensively clone Args, Env, and PathGrants (Target included).
	args := []string{"a"}
	env := []string{"K=V"}
	grants := []PathGrant{{Path: "/tmp", Target: "/mnt", Access: ReadOnly}}
	sb, err := New(Spec{Exec: "/bin/sh", Root: "/tree", Args: args, Env: env, PathGrants: grants})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	args[0] = "mutated"
	env[0] = "MUTATED=1"
	grants[0].Access = ReadWrite
	grants[0].Target = "/mutated"
	gotSpec := specOf(sb)
	if len(gotSpec.Args) != 1 || gotSpec.Args[0] != "a" ||
		len(gotSpec.Env) != 1 || gotSpec.Env[0] != "K=V" ||
		len(gotSpec.PathGrants) != 1 || gotSpec.PathGrants[0].Access != ReadOnly ||
		gotSpec.PathGrants[0].Target != "/mnt" {
		t.Fatalf("New did not defensively clone Spec slices: %+v", gotSpec)
	}
	// Pre-Start Stats must consistently report AccountingNone with nil error on every platform.
	st, err := sb.Stats()
	if err != nil || st.Accounting != AccountingNone {
		t.Fatalf("pre-Start Stats = %+v, %v; want AccountingNone, nil", st, err)
	}
	if sb.Tier() != None {
		t.Fatalf("pre-Start Tier = %v, want None", sb.Tier())
	}

	// CPUSeconds overflow check.
	if err := checkCPUSeconds(maxCPUSeconds); err != nil {
		t.Fatalf("checkCPUSeconds(maxCPUSeconds) = %v, want nil", err)
	}
	for _, over := range []uint64{maxCPUSeconds + 1, math.MaxUint64} {
		if err := checkCPUSeconds(over); !errors.Is(err, ErrUndeliverable) {
			t.Fatalf("checkCPUSeconds(%d) = %v, want ErrUndeliverable", over, err)
		}
	}
}

// TestProbeCacheTransientAndCancellation pins that probeCache does not
// permanently cache transient resource errors or cancelled probes,
// concurrent callers respect their own context deadlines, waiters
// retry after leader cancellation, and panics clean up in-flight slots.
func TestProbeCacheTransientAndCancellation(t *testing.T) {
	var c probeCache[int]
	var calls atomic.Int32
	transientErr := sampleTransientProbeErr()

	// Transient OS resource error must not poison the cache.
	if _, err := c.get(context.Background(), "k", func(context.Context) (int, error) {
		calls.Add(1)
		return 0, transientErr
	}); !errors.Is(err, transientErr) {
		t.Fatalf("transient probe = %v, want %v", err, transientErr)
	}
	v, err := c.get(context.Background(), "k", func(context.Context) (int, error) {
		calls.Add(1)
		return 42, nil
	})
	if err != nil || v != 42 || calls.Load() != 2 {
		t.Fatalf("retry after transient error = (%d, %v) calls=%d, want (42, nil) calls=2", v, err, calls.Load())
	}

	// Concurrent waiter with short deadline returns promptly without blocking on a slow probe.
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_, _ = c.get(context.Background(), "slow", func(context.Context) (int, error) {
			close(started)
			<-release
			return 7, nil
		})
	}()
	<-started
	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = c.get(shortCtx, "slow", func(context.Context) (int, error) {
		t.Error("waiter should not run duplicate probe while first is in flight")
		return 0, nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("short waiter = %v, want DeadlineExceeded", err)
	}
	close(release)
	v, err = c.get(context.Background(), "slow", func(context.Context) (int, error) { return 0, nil })
	if err != nil || v != 7 {
		t.Fatalf("after slow probe completes = (%d, %v), want (7, nil)", v, err)
	}

	// Leader cancellation wakes waiting follower, which retries and caches success.
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderStarted := make(chan struct{})
	leaderDone := make(chan error, 1)
	go func() {
		_, lerr := c.get(leaderCtx, "leader-cancel", func(ctx context.Context) (int, error) {
			close(leaderStarted)
			<-ctx.Done()
			return 0, ctx.Err()
		})
		leaderDone <- lerr
	}()
	<-leaderStarted
	followerDone := make(chan int, 1)
	go func() {
		fv, ferr := c.get(context.Background(), "leader-cancel", func(context.Context) (int, error) {
			return 99, nil
		})
		if ferr != nil {
			t.Errorf("follower retry failed: %v", ferr)
		}
		followerDone <- fv
	}()
	time.Sleep(10 * time.Millisecond)
	cancelLeader()
	if lerr := <-leaderDone; !errors.Is(lerr, context.Canceled) {
		t.Fatalf("leader = %v, want context.Canceled", lerr)
	}
	if fv := <-followerDone; fv != 99 {
		t.Fatalf("follower = %d, want 99", fv)
	}

	// Panic during probe cleans up in-flight state so a subsequent call succeeds.
	func() {
		defer func() { _ = recover() }()
		_, _ = c.get(context.Background(), "panic-key", func(context.Context) (int, error) {
			panic("boom")
		})
	}()
	pv, perr := c.get(context.Background(), "panic-key", func(context.Context) (int, error) {
		return 123, nil
	})
	if perr != nil || pv != 123 {
		t.Fatalf("after panic = (%d, %v), want (123, nil)", pv, perr)
	}
}

// TestTargetSpellingAndNonPivotedRowRefusals pins portable checkSpelling
// and non-pivoted row refusals for PathGrant.Target across platforms.
func TestTargetSpellingAndNonPivotedRowRefusals(t *testing.T) {
	hostDir := t.TempDir()
	hostExec := filepath.Join(hostDir, "app")

	validSpecs := []Spec{
		{Exec: hostExec, PathGrants: []PathGrant{{Path: hostDir}}},
		{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir}}},
		{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src"}}},
		{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/mnt/sub/work"}}},
		{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/" + strings.Repeat("a", 255)}}},
	}
	for i, sp := range validSpecs {
		if err := checkSpelling(sp); err != nil {
			t.Fatalf("validSpecs[%d] checkSpelling(%+v) = %v, want nil", i, sp, err)
		}
	}

	faultSpecs := []struct {
		name string
		spec Spec
		want string
	}{
		{
			name: "target without Root",
			spec: Spec{Exec: hostExec, PathGrants: []PathGrant{{Path: hostDir, Target: "/src"}}},
			want: "target requires a Root",
		},
		{
			name: "target slash replaces Root",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/"}}},
			want: "cannot replace Root",
		},
		{
			name: "target relative",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "src"}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target trailing slash",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src/"}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target double slash",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "//src"}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target internal double slash",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src//sub"}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target dot",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src/."}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target dotdot",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src/.."}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target internal dotdot",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src/../dst"}}},
			want: "not a clean tree-absolute path",
		},
		{
			name: "target nul",
			spec: Spec{Exec: "/app", Root: hostDir, PathGrants: []PathGrant{{Path: hostDir, Target: "/src\x00bad"}}},
			want: "not a clean tree-absolute path",
		},
	}
	for _, tc := range faultSpecs {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSpelling(tc.spec)
			if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkSpelling = %v, want ErrUndeliverable containing %q", err, tc.want)
			}
		})
	}

	// Non-pivoted rows (OS and Minimal) refuse any non-empty Target,
	// even when Target equals Path.
	sameTarget := filepath.ToSlash(hostDir)
	if !strings.HasPrefix(sameTarget, "/") {
		sameTarget = "/same"
	}
	for _, tgt := range []string{"/src", sameTarget} {
		sp := Spec{
			Exec:       "/app",
			Root:       hostDir,
			Network:    true,
			Limits:     Limits{CPUSeconds: 5},
			PathGrants: []PathGrant{{Path: hostDir, Target: tgt, Access: ReadWrite}},
		}
		if err := osRow().refuses(sp); !errors.Is(err, ErrUndeliverable) {
			t.Fatalf("osRow().refuses(Target=%q) = %v, want ErrUndeliverable", tgt, err)
		}
		if err := minimalRow().refuses(sp); !errors.Is(err, ErrUndeliverable) {
			t.Fatalf("minimalRow().refuses(Target=%q) = %v, want ErrUndeliverable", tgt, err)
		}
	}

	// Direct resolveTree defensive refusals for bad Exec under Root and
	// Target without Root.
	tree := treeFor(t)
	if _, err := resolveTree(Spec{Exec: "/missing", Root: tree}, func(string) error { return nil }); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("resolveTree(missing Exec) = %v, want ErrUndeliverable", err)
	}
	if _, err := resolveTree(Spec{Exec: hostExec, PathGrants: []PathGrant{{Path: hostDir, Target: "/src"}}}, func(string) error { return nil }); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("resolveTree(Target without Root) = %v, want ErrUndeliverable", err)
	}
}
