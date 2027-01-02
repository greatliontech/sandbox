//go:build linux

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/greatliontech/sandbox/internal/nslinux"
	"github.com/greatliontech/sandbox/internal/rlimit"
	"github.com/greatliontech/sandbox/internal/testdemand"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// worldTree is the static probe binary built once into a bare tree
// for the Root tests; empty when the build failed, with the reason.
var (
	worldTree         string
	worldTreeErr      error
	usernsUnavailable string // non-empty when the host cannot create user namespaces
)

const probeEnv = "SANDBOX_TEST_USERNS_PROBE"

// The Landlock TCP witness: the test binary re-execed under
// landlockTCPEnv ("deny" or "allow") restricts itself with the TCP
// rights handled or not and execs the world probe at
// landlockTCPWorld to connect to landlockTCPAddr.
const (
	landlockTCPEnv   = "SANDBOX_TEST_LANDLOCK_TCP"
	landlockTCPWorld = "SANDBOX_TEST_LANDLOCK_WORLD"
	landlockTCPAddr  = "SANDBOX_TEST_LANDLOCK_ADDR"
)

// TestMain builds the world probe once (CGO_ENABLED=0, so the tree
// needs no libraries) into a tree shaped for the Root tests: the
// probe at /world, a marker file, and the directories the exact
// listing test expects. It also probes user-namespace creation
// directly — a clone of this binary under CLONE_NEWUSER running no
// tests — so the live tests skip only for that host capability and
// fail for everything else.
func TestMain(m *testing.M) {
	if os.Getenv(probeEnv) == "1" {
		os.Exit(0)
	}
	if os.Getenv(targetAliasChildEnv) == "1" || os.Getenv(composeWorldChildEnv) != "" {
		os.Exit(m.Run())
	}
	if mode := os.Getenv(landlockTCPEnv); mode != "" {
		landlockTCPChild(mode)
	}
	dir, err := os.MkdirTemp("", "sandbox-tree-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "world"), "testdata/world/main.go")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		worldTreeErr = fmt.Errorf("building the world probe: %v\n%s", err, out)
	} else {
		for _, d := range []string{"etc", "grant-ro", "grant-rw", "run"} {
			if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
				worldTreeErr = err
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "etc", "tree-marker"), []byte("tree"), 0o644); err != nil {
			worldTreeErr = err
		}
		worldTree = dir
	}
	usernsUnavailable = probeUserns()
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// probeUserns reports why user namespaces are unavailable, or "".
// Only the kernel's refusals count (EPERM for a disabled or
// restricted feature, ENOSPC for an exhausted namespace budget); any
// other failure to run the probe is a broken harness and aborts the
// run rather than turning into a skip.
func probeUserns() string {
	probe := exec.Command(os.Args[0], "-test.run=^$")
	probe.Env = append(os.Environ(), probeEnv+"=1")
	probe.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := probe.CombinedOutput()
	if err == nil {
		return ""
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EINVAL) {
		return fmt.Sprintf("%v: %s", err, out)
	}
	fmt.Fprintf(os.Stderr, "user-namespace probe failed for a reason other than availability: %v\n%s", err, out)
	os.Exit(1)
	return ""
}

// requireUserns skips a Strong-row arm where the host cannot create
// user namespaces at all — unless SANDBOX_TEST_REQUIRE_USERNS demands
// the row, in which case a host that was meant to deliver it fails
// instead of skipping past every Strong-row arm.
func requireUserns(t testing.TB) {
	t.Helper()
	unavailable := ""
	if usernsUnavailable != "" {
		unavailable = "user namespaces are unavailable here: " + usernsUnavailable
	}
	testdemand.Live(t, "SANDBOX_TEST_REQUIRE_USERNS", unavailable)
}

// startOrSkip starts the sandbox where the host can create user
// namespaces (requireUserns says what happens where it cannot);
// every Start failure on a capable host is the test's to judge.
func startOrSkip(t *testing.T, sb Sandbox) {
	t.Helper()
	requireUserns(t)
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
}

func requireTree(t *testing.T) {
	t.Helper()
	if worldTreeErr != nil {
		t.Fatal(worldTreeErr)
	}
}

// wantSupervisedProcPids verifies that pidFact names a non-init PID (> 1)
// and returns the sorted /proc numeric directory listing ("1" and pidFact)
// expected inside a supervised Strong PID namespace.
func wantSupervisedProcPids(t *testing.T, pidFact string) string {
	t.Helper()
	pid, err := strconv.Atoi(pidFact)
	if err != nil || pid <= 1 {
		t.Fatalf("supervised Strong payload pid = %q, want integer > 1", pidFact)
	}
	pids := []string{"1", pidFact}
	sort.Strings(pids)
	return strings.Join(pids, ",")
}

// TestNamespaceIsolation is the core spike: a pure-Go, create-only sandbox must
// run a process in fresh PID and UTS namespaces with no cgo.
//
//   - By default (AsInit false), PID 1 supervises the non-init payload (pid > 1,
//     /proc showing only PID 1 and the payload); under AsInit true, the payload
//     itself runs as pid=1.
//   - the hostname proves the new UTS namespace + Sethostname.
//   - uid=0 proves the user namespace mapping (mapped root inside, real uid out).
//
// Each assertion is load-bearing: drop CLONE_NEWPID and /proc exposes the host;
// drop Sethostname and the hostname won't match; drop CLONE_NEWUSER + mappings
// and uid!=0.
func TestNamespaceIsolation(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}

	t.Run("default_supervised", func(t *testing.T) {
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:     "/bin/sh",
			Args:     []string{"-c", "printf 'pid=%s\nuid=%s\nhost=%s\n' \"$$\" \"$(id -u)\" \"$(cat /proc/sys/kernel/hostname)\""},
			Hostname: "spikebox",
			Stdout:   &out,
			Stderr:   &out,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		startOrSkip(t, sb)

		es, err := sb.Wait()
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		got := out.String()
		if es.Code != 0 {
			t.Fatalf("exit code = %d, output: %q", es.Code, got)
		}
		f := facts(got)
		if pid, err := strconv.Atoi(f["pid"]); err != nil || pid <= 1 || pid >= 128 {
			t.Errorf("supervised PID namespace pid = %q, want 1 < pid < 128 (output: %q)", f["pid"], got)
		}
		if f["uid"] != "0" {
			t.Errorf("user namespace not mapped: want uid=0, output: %q", got)
		}
		if f["host"] != "spikebox" {
			t.Errorf("UTS namespace not isolated: want host=spikebox, output: %q", got)
		}
		if sb.Tier() != Strong {
			t.Errorf("Tier() = %v, want strong", sb.Tier())
		}
	})

	t.Run("as_init", func(t *testing.T) {
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:     "/bin/sh",
			Args:     []string{"-c", "echo pid=$$ uid=$(id -u) host=$(cat /proc/sys/kernel/hostname)"},
			Hostname: "spikebox",
			AsInit:   true,
			Stdout:   &out,
			Stderr:   &out,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		startOrSkip(t, sb)

		es, err := sb.Wait()
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
		got := out.String()
		if es.Code != 0 {
			t.Fatalf("exit code = %d, output: %q", es.Code, got)
		}
		if !strings.Contains(got, "pid=1") {
			t.Errorf("AsInit PID namespace: want pid=1, output: %q", got)
		}
		if !strings.Contains(got, "uid=0") {
			t.Errorf("user namespace not mapped: want uid=0, output: %q", got)
		}
		if !strings.Contains(got, "host=spikebox") {
			t.Errorf("UTS namespace not isolated: want host=spikebox, output: %q", got)
		}
		if sb.Tier() != Strong {
			t.Errorf("Tier() = %v, want strong", sb.Tier())
		}
	})
}

// TestExitCodePropagation checks a non-zero exit is reported, not swallowed.
func TestExitCodePropagation(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	sb, err := New(Spec{Exec: "/bin/sh", Args: []string{"-c", "exit 7"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	es, err := sb.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if es.Code != 7 {
		t.Errorf("exit code = %d, want 7", es.Code)
	}
}

// worldFixture copies the world tree into a fresh directory and adds
// mount targets for the given host paths, so a test can shape its
// own tree without touching the shared fixture.
func worldFixture(t *testing.T, targets ...string) string {
	t.Helper()
	requireTree(t)
	tree := t.TempDir()
	if err := os.CopyFS(tree, os.DirFS(worldTree)); err != nil {
		t.Fatal(err)
	}
	for _, p := range targets {
		if err := os.MkdirAll(filepath.Join(tree, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return tree
}

// The Strong world under a Root: the tree is "/", read-only; the
// read-only grant is readable and not writable; the read-write grant
// and the rendezvous directory are writable, at their own paths; the
// working directory is inside the tree; the sandbox's own read-only
// PID-namespace /proc and minimal read-only /dev pseudo-devices are
// mounted as Linux's execution substrate; the environment is empty
// when unstated; and none of it wrote into the tree itself,
// transiently or otherwise (mtimes included).
func TestRootWorld(t *testing.T) {
	roHost := t.TempDir()
	rwHost := t.TempDir()
	runHost := t.TempDir()
	if err := os.WriteFile(filepath.Join(roHost, "marker"), []byte("granted"), 0o644); err != nil {
		t.Fatal(err)
	}
	tree := worldFixture(t, roHost, rwHost, runHost)
	before := snapshot(t, tree)

	var out, errOut bytes.Buffer
	sb, err := New(Spec{
		Exec:       "/world",
		Args:       []string{roHost, rwHost, runHost},
		Root:       tree,
		WorkDir:    "/etc",
		Hostname:   "world",
		PathGrants: []PathGrant{{Path: roHost, Access: ReadOnly}, {Path: rwHost, Access: ReadWrite}},
		RuntimeDir: runHost,
		Stdout:     &out,
		Stderr:     &errOut,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	es, err := sb.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if es.Code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", es.Code, errOut.String())
	}
	f := facts(out.String())
	if f["cwd"] != "/etc" {
		t.Errorf("cwd = %q, want /etc", f["cwd"])
	}
	// The three host paths live under one temp parent, which the
	// fixture materialized as one extra entry in the tree's root,
	// alongside the Linux execution substrate (/dev and /proc).
	wantRoot := "dev,etc,grant-ro,grant-rw,proc,run," + strings.SplitN(strings.TrimPrefix(roHost, "/"), "/", 2)[0] + ",world"
	if f["root"] != wantRoot {
		t.Errorf("root view = %q, want exactly %q", f["root"], wantRoot)
	}
	if f["env"] != "0" {
		t.Errorf("env = %s entries under a Root with none stated", f["env"])
	}
	if f["proc-hostname"] != `"world"` {
		t.Errorf("proc-hostname = %s, want %q (the sandbox's own UTS hostname)", f["proc-hostname"], "world")
	}
	if f["proc-write"] != syscall.EROFS.Error() {
		t.Errorf("proc-write = %q, want %q", f["proc-write"], syscall.EROFS)
	}
	if wantPids := wantSupervisedProcPids(t, f["pid"]); f["proc-pids"] != wantPids {
		t.Errorf("proc-pids = %q, want %q (isolated supervised PID namespace)", f["proc-pids"], wantPids)
	}
	if f["proc-exe"] != "/world" {
		t.Errorf("proc-exe = %q, want /world", f["proc-exe"])
	}
	if f["dev-entries"] != "full,null,random,urandom,zero" {
		t.Errorf("dev-entries = %q, want full,null,random,urandom,zero", f["dev-entries"])
	}
	if f["dev-urandom"] != "ok" || f["dev-null-write"] != "ok" || f["dev-null-chmod"] != syscall.EROFS.Error() || f["dev-dir-write-err"] != "true" {
		t.Errorf("dev substrate: urandom=%q null-write=%q null-chmod=%q dir-write-err=%q", f["dev-urandom"], f["dev-null-write"], f["dev-null-chmod"], f["dev-dir-write-err"])
	}
	if f["write-root-err"] != "true" || f["mkdir-root-err"] != "true" {
		t.Errorf("root writable: write-err=%s mkdir-err=%s", f["write-root-err"], f["mkdir-root-err"])
	}
	if f["ro-read"] != `"granted"` || f["ro-read-err"] != "false" || f["ro-write-err"] != "true" {
		t.Errorf("read-only grant: read=%s read-err=%s write-err=%s", f["ro-read"], f["ro-read-err"], f["ro-write-err"])
	}
	if f["rw-write-err"] != "false" {
		t.Errorf("read-write grant not writable")
	}
	if f["run-write-err"] != "false" {
		t.Errorf("rendezvous directory not writable")
	}
	if _, err := os.Stat(filepath.Join(rwHost, "probe")); err != nil {
		t.Errorf("read-write grant's write did not reach the host: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runHost, "sock")); err != nil {
		t.Errorf("rendezvous write did not reach the host: %v", err)
	}
	if after := snapshot(t, tree); after != before {
		t.Errorf("the tree was written:\nbefore: %s\nafter:  %s", before, after)
	}
}

// A Root world with nothing but the tree: the entrypoint comes from
// the tree and the working directory defaults to its root.
func TestRootWorldBare(t *testing.T) {
	requireTree(t)
	var out bytes.Buffer
	sb, err := New(Spec{Exec: "/world", Root: worldTree, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %v %+v %s", err, es, out.String())
	}
	f := facts(out.String())
	if f["cwd"] != "/" || f["root"] != "dev,etc,grant-ro,grant-rw,proc,run,world" {
		t.Errorf("bare world: cwd=%q root=%q", f["cwd"], f["root"])
	}
	wantBarePids := wantSupervisedProcPids(t, f["pid"])
	if f["proc-pids"] != wantBarePids || f["proc-exe"] != "/world" || f["dev-entries"] != "full,null,random,urandom,zero" {
		t.Errorf("bare substrate: pids=%q (want %q) exe=%q dev=%q", f["proc-pids"], wantBarePids, f["proc-exe"], f["dev-entries"])
	}
}

// A read-only (0555) Root that already carries /proc and /dev
// directories (the shape of a distroless image) mounts the substrate
// directly without staging and without writing a byte to the tree; a
// read-only (0555) scratch Root lacking /proc and /dev (plus a
// top-level symlink and partial proc-only / dev-only variants) stages
// cleanly over tmpfs without touching disk.
func TestRootWorldSubstrateReadOnlyTrees(t *testing.T) {
	for _, tc := range []struct {
		name    string
		hasProc bool
		hasDev  bool
	}{
		{"scratch-staged", false, false},
		{"proc-only-staged", true, false},
		{"dev-only-staged", false, true},
		{"preexisting-proc-dev", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := worldFixture(t)
			if err := os.Symlink("etc/tree-marker", filepath.Join(tree, "marker-link")); err != nil {
				t.Fatal(err)
			}
			if tc.hasProc {
				if err := os.Mkdir(filepath.Join(tree, "proc"), 0o555); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hasDev {
				if err := os.Mkdir(filepath.Join(tree, "dev"), 0o555); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(tree, 0o555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(tree, 0o755) })
			before := snapshot(t, tree)

			var out, errOut bytes.Buffer
			sb, err := New(Spec{
				Exec:     "/world",
				Args:     []string{"/marker-link"},
				Root:     tree,
				Hostname: "sub-test",
				Stdout:   &out,
				Stderr:   &errOut,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			startOrSkip(t, sb)
			if es, err := sb.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait: %v %+v stderr=%s", err, es, errOut.String())
			}
			f := facts(out.String())
			for k, want := range map[string]string{
				"proc-hostname":     `"sub-test"`,
				"proc-write":        syscall.EROFS.Error(),
				"proc-pids":         wantSupervisedProcPids(t, f["pid"]),
				"proc-exe":          "/world",
				"dev-entries":       "full,null,random,urandom,zero",
				"dev-urandom":       "ok",
				"dev-null-write":    "ok",
				"dev-null-chmod":    syscall.EROFS.Error(),
				"dev-dir-write-err": "true",
				"ro-read":           `"tree"`,
				"ro-read-err":       "false",
				"ro-write-err":      "true",
				"write-root-err":    "true",
				"mkdir-root-err":    "true",
			} {
				if f[k] != want {
					t.Errorf("%s = %q, want %q", k, f[k], want)
				}
			}
			if !strings.Contains(","+f["root"]+",", ",marker-link,") {
				t.Errorf("top-level symlink missing from root=%q", f["root"])
			}
			if after := snapshot(t, tree); after != before {
				t.Errorf("tree modified:\nbefore: %s\nafter:  %s", before, after)
			}
		})
	}
}

func setupReadOnlyFileGrant(grantPath string) func(t *testing.T, tree string) Spec {
	return func(t *testing.T, tree string) Spec {
		t.Helper()
		target := filepath.Join(tree, grantPath)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		return Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: grantPath, Access: ReadOnly}}}
	}
}

func setupProcSelfCwdHopGrant(t *testing.T, tree string) Spec {
	t.Helper()
	safeDir := t.TempDir()
	hop := filepath.Join(t.TempDir(), "hop-proc-cwd")
	if err := os.Symlink("/proc/self/cwd", hop); err != nil {
		t.Fatal(err)
	}
	chdirForTest(t, safeDir)
	if err := os.MkdirAll(filepath.Join(tree, hop), 0o755); err != nil {
		t.Fatal(err)
	}
	return Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: hop, Access: ReadWrite}}}
}

func setupRootProcSelfExeTree(t *testing.T, tree string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(tree, "proc", "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/world", filepath.Join(tree, "proc", "self", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(tree, "run")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/exe", filepath.Join(tree, "run")); err != nil {
		t.Fatal(err)
	}
}

// Substrate conflicts are refused before cloning as ErrUndeliverable:
// a Root whose /proc or /dev is a file or symlink, an Exec or WorkDir
// overlapping /proc or /dev, or a grant/RuntimeDir landing on or
// beneath /proc or /dev.
func TestRootSubstrateRefusals(t *testing.T) {
	requireUserns(t)
	for _, tc := range []struct {
		name  string
		want  string
		setup func(t *testing.T, tree string) Spec
	}{
		{
			name: "proc-is-file",
			want: "root /proc is not a directory",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.WriteFile(filepath.Join(tree, "proc"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree}
			},
		},
		{
			name: "proc-is-symlink",
			want: "root /proc is not a directory",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.Symlink("/etc", filepath.Join(tree, "proc")); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree}
			},
		},
		{
			name: "dev-is-file",
			want: "root /dev is not a directory",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.WriteFile(filepath.Join(tree, "dev"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree}
			},
		},
		{
			name: "dev-is-symlink",
			want: "root /dev is not a directory",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.Symlink("/etc", filepath.Join(tree, "dev")); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree}
			},
		},
		{
			name: "exec-under-proc",
			want: "exec /proc/app overlaps Linux execution substrate /proc",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.MkdirAll(filepath.Join(tree, "proc"), 0o755); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(tree, "world"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(tree, "proc", "app"), data, 0o755); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/proc/app", Root: tree}
			},
		},
		{
			name: "workdir-under-proc",
			want: "workdir /proc/1 lies beneath Linux execution substrate /proc",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.MkdirAll(filepath.Join(tree, "proc", "1"), 0o755); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree, WorkDir: "/proc/1"}
			},
		},
		{
			name:  "grant-on-dev-null",
			want:  "overlaps Linux execution substrate /dev",
			setup: setupReadOnlyFileGrant("/dev/null"),
		},
		{
			name:  "grant-on-proc-version",
			want:  "overlaps Linux execution substrate /proc",
			setup: setupReadOnlyFileGrant("/proc/version"),
		},
		{
			name: "runtime-dir-under-dev",
			want: "overlaps Linux execution substrate /dev",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.MkdirAll(filepath.Join(tree, "dev", "shm"), 0o755); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree, RuntimeDir: "/dev/shm"}
			},
		},
		{
			name:  "grant-symlink-hop-through-proc-self-cwd",
			want:  "overlaps Linux execution substrate /proc",
			setup: setupProcSelfCwdHopGrant,
		},
		{
			name: "exec-proc-self-exe-symlink",
			want: "overlaps Linux execution substrate /proc",
			setup: func(t *testing.T, tree string) Spec {
				setupRootProcSelfExeTree(t, tree)
				return Spec{Root: tree, Exec: "/proc/self/exe"}
			},
		},
		{
			name: "exec-hop-through-proc-self-exe",
			want: "overlaps Linux execution substrate /proc",
			setup: func(t *testing.T, tree string) Spec {
				setupRootProcSelfExeTree(t, tree)
				return Spec{Root: tree, Exec: "/run"}
			},
		},
		{
			name: "workdir-hop-through-proc-self",
			want: "lies beneath Linux execution substrate /proc",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.MkdirAll(filepath.Join(tree, "proc"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/etc", filepath.Join(tree, "proc", "self")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/proc/self", filepath.Join(tree, "wd")); err != nil {
					t.Fatal(err)
				}
				return Spec{Root: tree, Exec: "/world", WorkDir: "/wd"}
			},
		},
		{
			name: "workdir-hop-through-dev-sub",
			want: "lies beneath Linux execution substrate /dev",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.MkdirAll(filepath.Join(tree, "dev"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/etc", filepath.Join(tree, "dev", "sub")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("/dev/sub", filepath.Join(tree, "wd_dev")); err != nil {
					t.Fatal(err)
				}
				return Spec{Root: tree, Exec: "/world", WorkDir: "/wd_dev"}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := worldFixture(t)
			spec := tc.setup(t, tree)
			sb, err := New(spec)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = sb.Start(context.Background())
			if err == nil {
				_ = sb.Destroy()
				t.Fatalf("Start succeeded, want ErrUndeliverable (%s)", tc.want)
			}
			if sb.(*linuxSandbox).cmd != nil {
				t.Fatalf("Start cloned a child process before refusing %s", tc.name)
			}
			if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Start err = %v, want ErrUndeliverable containing %q", err, tc.want)
			}
		})
	}
}

// TestRootPathSubstrateRefusals verifies on both the Strong and OS rows
// that a Root targeting "/", targeting or beneath /dev (or /proc), or
// hopping through /proc on the way to a valid tree is refused with
// ErrUndeliverable before cloning any child process.
func TestRootPathSubstrateRefusals(t *testing.T) {
	requireTree(t)
	worldBin := filepath.Join(worldTree, "world")
	worldBytes, err := os.ReadFile(worldBin)
	if err != nil {
		t.Fatal(err)
	}

	var devSubDir, devRelExec string
	if fi, serr := os.Stat("/dev/shm"); serr == nil && fi.IsDir() {
		if d, merr := os.MkdirTemp("/dev/shm", "sandbox-devroot-*"); merr == nil {
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			if werr := os.WriteFile(filepath.Join(d, "world"), worldBytes, 0o755); werr == nil {
				devSubDir = d
				devRelExec = "/shm/" + filepath.Base(d) + "/world"
			}
		}
	}

	rows := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{
			name: "strong",
			setup: func(t *testing.T) {
				t.Helper()
				requireUserns(t)
				withHost(t, hostFacts{})
			},
		},
		{
			name: "os",
			setup: func(t *testing.T) {
				t.Helper()
				osHost(t)
			},
		},
	}

	assertRefused := func(t *testing.T, spec Spec, want string) {
		t.Helper()
		sb, err := New(spec)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if err == nil {
			_ = sb.Destroy()
			t.Fatalf("Start succeeded, want ErrUndeliverable (%s)", want)
		}
		if sb.(*linuxSandbox).cmd != nil {
			t.Fatalf("Start cloned a child process before refusing %+v", spec)
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), want) {
			t.Fatalf("Start = %v, want ErrUndeliverable containing %q", err, want)
		}
	}

	for _, rc := range rows {
		t.Run(rc.name, func(t *testing.T) {
			rc.setup(t)

			t.Run("root-slash", func(t *testing.T) {
				assertRefused(t, Spec{Root: "/", Exec: worldBin}, "root / overlaps Linux execution substrate /proc and /dev")
			})

			t.Run("root-dev", func(t *testing.T) {
				if devRelExec == "" {
					t.Skip("/dev/shm not writable for static ELF fixture")
				}
				assertRefused(t, Spec{Root: "/dev", Exec: devRelExec}, "root /dev overlaps Linux execution substrate /dev")
				assertRefused(t, Spec{Root: devSubDir, Exec: "/world"}, "overlaps Linux execution substrate /dev")
			})

			t.Run("root-hop-through-proc-self-cwd", func(t *testing.T) {
				tree := worldFixture(t)
				hop := filepath.Join(t.TempDir(), "hop-root-proc-cwd")
				if err := os.Symlink("/proc/self/cwd", hop); err != nil {
					t.Fatal(err)
				}
				chdirForTest(t, tree)
				assertRefused(t, Spec{Root: hop, Exec: "/world"}, "overlaps Linux execution substrate /proc")
			})
		})
	}
}

// On the OS row under a Root, any grant or rendezvous directory whose
// tree target hits /proc or /dev, hops through /proc or /dev, or whose
// host entry overlaps any of the five Landlock substrate devices
// (including via a symlink or parent directory such as /dev) is refused
// as ErrUndeliverable so Landlock's union semantics can never widen a
// ReadOnly grant and child Chdir cannot retarget a /proc-relative grant.
func TestOSRowSubstrateRefusals(t *testing.T) {
	osHost(t)
	linkDir := t.TempDir()
	linkToNull := filepath.Join(linkDir, "null-link")
	if err := os.Symlink("/dev/null", linkToNull); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		want  string
		setup func(t *testing.T, tree string) Spec
	}{
		{
			name:  "ro-grant-dev-null",
			want:  "overlaps Linux execution substrate /dev",
			setup: setupReadOnlyFileGrant("/dev/null"),
		},
		{
			name: "ro-grant-dev-dir",
			want: "overlaps Linux execution substrate /dev",
			setup: func(t *testing.T, tree string) Spec {
				if err := os.MkdirAll(filepath.Join(tree, "dev"), 0o755); err != nil {
					t.Fatal(err)
				}
				return Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: "/dev", Access: ReadOnly}}}
			},
		},
		{
			name:  "ro-grant-symlink-to-dev-null",
			want:  "overlaps Linux execution substrate /dev",
			setup: setupReadOnlyFileGrant(linkToNull),
		},
		{
			name:  "ro-grant-proc-version",
			want:  "overlaps Linux execution substrate /proc",
			setup: setupReadOnlyFileGrant("/proc/version"),
		},
		{
			name:  "rw-grant-hop-through-proc-self-cwd",
			want:  "overlaps Linux execution substrate /proc",
			setup: setupProcSelfCwdHopGrant,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := worldFixture(t)
			spec := tc.setup(t, tree)
			sb, err := New(spec)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = sb.Start(context.Background())
			if err == nil {
				_ = sb.Destroy()
				t.Fatalf("Start succeeded, want ErrUndeliverable (%s)", tc.want)
			}
			if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Start err = %v, want ErrUndeliverable containing %q", err, tc.want)
			}
		})
	}
}

// Undeliverable intents refuse Start with ErrUndeliverable, naming the
// diagnosis, before anything is cloned.
func TestRootRefusesUndeliverable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	dirHost := t.TempDir()   // its tree target is a symlink
	nested := t.TempDir()    // a grant whose tree-side parent is a symlink
	wrongKind := t.TempDir() // its tree target is a file
	outer := t.TempDir()
	inner := filepath.Join(outer, "inner")
	if err := os.Mkdir(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	tree := worldFixture(t, filepath.Dir(dirHost), filepath.Dir(nested), filepath.Dir(wrongKind), outer, inner)
	if err := os.Symlink("/etc", filepath.Join(tree, dirHost)); err != nil {
		t.Fatal(err)
	}
	// The parent of nested's target is a symlink to a real directory
	// holding a real "data" entry: every component but the last is a
	// symlink's, which is the case a final-component check misses.
	nestedData := filepath.Join(nested, "data")
	if err := os.Mkdir(nestedData, 0o755); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(tree, "elsewhere")
	if err := os.MkdirAll(filepath.Join(elsewhere, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(tree, nested)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, wrongKind), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		spec Spec
		want string // the diagnosis the refusal names
	}{
		"root is a file":           {Spec{Exec: "/world", Root: file}, "is not a directory"},
		"root missing":             {Spec{Exec: "/world", Root: filepath.Join(tree, "nope")}, "root"},
		"exec relative":            {Spec{Exec: "world", Root: tree}, "is not an absolute path"},
		"exec not in tree":         {Spec{Exec: "/absent", Root: tree}, "exec /absent is not in the tree"},
		"exec is a directory":      {Spec{Exec: "/etc", Root: tree}, "is a directory in the tree"},
		"workdir not in tree":      {Spec{Exec: "/world", Root: tree, WorkDir: "/nowhere"}, "workdir /nowhere is not in the tree"},
		"workdir not a directory":  {Spec{Exec: "/world", Root: tree, WorkDir: "/world"}, "is not a directory in the tree"},
		"grant has no target":      {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: t.TempDir()}}}, "has no target in the tree"},
		"grant target symlink":     {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: dirHost}}}, "passes through a symlink in the tree"},
		"grant parent symlink":     {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: nestedData}}}, "passes through a symlink in the tree (" + nested + ")"},
		"grant wrong kind":         {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: wrongKind}}}, "is a directory on the host but a file in the tree"},
		"grant absent on host":     {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: "/nonexistent-grant"}}}, "grant /nonexistent-grant"},
		"grant unclean":            {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: "/tmp/../tmp"}}}, "is not a clean absolute path"},
		"grants duplicate":         {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: outer, Access: ReadWrite}, {Path: outer, Access: ReadOnly}}}, "overlap"},
		"grants nested":            {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: outer}, {Path: inner}}}, "overlap"},
		"runtime dir over a grant": {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: outer, Access: ReadOnly}}, RuntimeDir: outer}, "overlap"},
		"runtime dir missing":      {Spec{Exec: "/world", Root: tree, RuntimeDir: t.TempDir()}, "runtime dir"},
		"grants overlap no root":   {Spec{Exec: "/bin/sh", PathGrants: []PathGrant{{Path: outer}, {Path: inner}}}, "overlap"},
		"grant of the root itself": {Spec{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: "/"}}}, "grant / holds the tree"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sb, err := New(c.spec)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = sb.Start(context.Background())
			if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Start = %v, want ErrUndeliverable naming %q", err, c.want)
			}
		})
	}
}

// A world that cannot be composed inside the namespaces refuses Start
// with ErrUndeliverable and the reason, from either side of the
// sentinel: a composition step (a hostname the kernel refuses) and the
// exec itself (an entrypoint present but not executable).
func TestStartReportsCompositionFailure(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	sb, err := New(Spec{Exec: "/world", Root: worldTree, Hostname: strings.Repeat("h", 300)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = sb.Start(context.Background())
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "hostname") {
		t.Fatalf("hostname refusal: %v", err)
	}
	if sb.(*linuxSandbox).cmd != nil {
		t.Fatal("a hostname the kernel would refuse was cloned for")
	}

	tree := worldFixture(t)
	if err := os.Chmod(filepath.Join(tree, "world"), 0o644); err != nil {
		t.Fatal(err)
	}
	sb, err = New(Spec{Exec: "/world", Root: tree})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = sb.Start(context.Background())
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "exec /world") {
		t.Fatalf("exec failure: %v", err)
	}
}

// Without a Root on the Strong row, the private host mount tree is
// remounted read-only throughout (all mounts included) with the
// sandbox's isolated read-only PID-namespace /proc and minimal
// read-only /dev mounted over "/", the host environment inherited,
// ReadOnly grants readable and write-denied, and ReadWrite grants and
// RuntimeDir writable while the host keeps writing to its own view.
func TestGrantsWithoutRoot(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	ungranted := t.TempDir()
	wd := t.TempDir()
	ro := t.TempDir()
	rw := t.TempDir()
	rt := t.TempDir()
	if err := os.WriteFile(filepath.Join(ungranted, "host.txt"), []byte("readable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "marker.txt"), []byte("ro-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(
		"cat %s/host.txt >/dev/null && echo host=readable; "+
			"(touch %s/x 2>/dev/null && echo ungranted=writable || echo ungranted=readonly); "+
			"(touch /tmp/sandbox-ungranted-$$ 2>/dev/null && echo tmp=writable || echo tmp=readonly); "+
			"(touch ./wd-probe 2>/dev/null && echo wd=writable || echo wd=readonly); "+
			"cat %s/marker.txt >/dev/null && (touch %s/x 2>/dev/null && echo ro=writable || echo ro=readonly); "+
			"touch %s/x && echo rw=writable; "+
			"touch %s/s && echo rt=writable; "+
			"head -c 4 /dev/urandom >/dev/null && echo devio=ok; "+
			"grep -q '^Pid:' /proc/self/status && echo proc=ok; "+
			"([ ! -e /dev/shm ] && echo devshm=hidden || echo devshm=visible); "+
			"([ -n \"$HOME\" ] && echo env=inherited)",
		ungranted, ungranted, ro, ro, rw, rt,
	)
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:       "/bin/sh",
		Args:       []string{"-c", script},
		WorkDir:    wd,
		PathGrants: []PathGrant{{Path: ro, Access: ReadOnly}, {Path: rw, Access: ReadWrite}},
		RuntimeDir: rt,
		Stdout:     &out,
		Stderr:     &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %v %+v %s", err, es, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"host=readable",
		"ungranted=readonly",
		"tmp=readonly",
		"wd=readonly",
		"ro=readonly",
		"rw=writable",
		"rt=writable",
		"devio=ok",
		"proc=ok",
		"devshm=hidden",
		"env=inherited",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("grants without root missing %q in %q", want, got)
		}
	}
	if err := os.WriteFile(filepath.Join(ro, "host"), nil, 0o644); err != nil {
		t.Fatalf("the host lost write access to its own directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ungranted, "host-after"), nil, 0o644); err != nil {
		t.Fatalf("the host lost write access to ungranted directory: %v", err)
	}
}

// TestReadOnlyHostWithoutRootAcrossSecurityRows verifies on both Strong
// and OS (Landlock) that when Root == "", dynamic binaries and host #!
// scripts execute normally, ungranted directories (t.TempDir(), /tmp,
// WorkDir) and ReadOnly grants are readable and write-denied, ReadWrite
// grants and RuntimeDir are writable, and /dev/null + /dev/urandom I/O
// and /proc/self/status reads succeed.
func TestReadOnlyHostWithoutRootAcrossSecurityRows(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	rows := []struct {
		name  string
		tier  Isolation
		setup func(t *testing.T)
	}{
		{
			name: "strong",
			tier: Strong,
			setup: func(t *testing.T) {
				t.Helper()
				requireUserns(t)
				withHost(t, hostFacts{})
			},
		},
		{
			name: "os",
			tier: OS,
			setup: func(t *testing.T) {
				t.Helper()
				osHost(t)
			},
		},
	}

	for _, rowCase := range rows {
		t.Run(rowCase.name, func(t *testing.T) {
			rowCase.setup(t)
			scriptDir := t.TempDir()
			ungranted := t.TempDir()
			wd := t.TempDir()
			roDir := t.TempDir()
			roFile := filepath.Join(t.TempDir(), "ro.txt")
			rwDir := t.TempDir()
			rtDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(ungranted, "data"), []byte("host-data"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(roDir, "ro-data"), []byte("ro-dir"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(roFile, []byte("ro-file"), 0o644); err != nil {
				t.Fatal(err)
			}

			scriptPath := filepath.Join(scriptDir, "probe.sh")
			scriptBody := fmt.Sprintf("#!/bin/sh\nset -e\n"+
				"cat %s/data >/dev/null && echo ungranted_read=ok\n"+
				"if touch %s/deny 2>/dev/null; then echo ungranted_write=BAD; else echo ungranted_write=denied; fi\n"+
				"if touch /tmp/sandbox-ro-host-$$ 2>/dev/null; then echo tmp_write=BAD; else echo tmp_write=denied; fi\n"+
				"if touch ./wd-deny 2>/dev/null; then echo wd_write=BAD; else echo wd_write=denied; fi\n"+
				"cat %s/ro-data >/dev/null && echo ro_dir_read=ok\n"+
				"if touch %s/deny 2>/dev/null; then echo ro_dir_write=BAD; else echo ro_dir_write=denied; fi\n"+
				"cat %s >/dev/null && echo ro_file_read=ok\n"+
				"if sh -c 'echo x > %s' 2>/dev/null; then echo ro_file_write=BAD; else echo ro_file_write=denied; fi\n"+
				"echo ok > %s/written && echo rw_write=ok\n"+
				"echo ok > %s/sock-marker && echo rt_write=ok\n"+
				"echo discard > /dev/null && head -c 8 /dev/urandom >/dev/null && echo dev_io=ok\n"+
				"grep -q '^Name:' /proc/self/status && echo proc_status=ok\n"+
				"if sh -c 'echo x > /proc/self/comm' 2>/dev/null; then echo proc_write=BAD; else echo proc_write=denied; fi\n",
				ungranted, ungranted, roDir, roDir, roFile, roFile, rwDir, rtDir,
			)
			if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
				t.Fatal(err)
			}

			var limits Limits
			if cgroupPlacement(t) || (rowCase.tier == Strong && kernelAtLeast(5, 14)) {
				limits = Limits{MaxProcs: 64}
			}

			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:    scriptPath,
				WorkDir: wd,
				PathGrants: []PathGrant{
					{Path: roDir, Access: ReadOnly},
					{Path: roFile, Access: ReadOnly},
					{Path: rwDir, Access: ReadWrite},
				},
				RuntimeDir: rtDir,
				Limits:     limits,
				Stdout:     &out,
				Stderr:     &out,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if sb.Tier() != rowCase.tier {
				t.Fatalf("Tier = %v, want %v", sb.Tier(), rowCase.tier)
			}
			es, err := sb.Wait()
			if err != nil || es.Code != 0 {
				t.Fatalf("Wait = %+v, %v\noutput:\n%s", es, err, out.String())
			}
			f := facts(out.String())
			for k, want := range map[string]string{
				"ungranted_read":  "ok",
				"ungranted_write": "denied",
				"tmp_write":       "denied",
				"wd_write":        "denied",
				"ro_dir_read":     "ok",
				"ro_dir_write":    "denied",
				"ro_file_read":    "ok",
				"ro_file_write":   "denied",
				"rw_write":        "ok",
				"rt_write":        "ok",
				"dev_io":          "ok",
				"proc_status":     "ok",
				"proc_write":      "denied",
			} {
				if f[k] != want {
					t.Errorf("%s = %q, want %q (full output:\n%s)", k, f[k], want, out.String())
				}
			}
			if cgroupPlacement(t) {
				st, err := sb.Stats()
				if err != nil || st.Accounting != AccountingCgroups {
					t.Errorf("Stats = %+v, %v; want AccountingCgroups", st, err)
				}
			}
		})
	}
}

// TestWithoutRootCgroupPidsMax verifies on both Strong and OS rows with
// Root == "" that cgroup Limits{MaxProcs: 64} and fork enforcement
// (pids.max) succeed and report AccountingCgroups even when Strong
// remounts /sys/fs/cgroup MS_RDONLY.
func TestWithoutRootCgroupPidsMax(t *testing.T) {
	requireTree(t)
	requireCgroups(t)
	worldBin := filepath.Join(worldTree, "world")

	for _, rowCase := range []struct {
		name  string
		tier  Isolation
		setup func(t *testing.T)
	}{
		{
			name: "strong",
			tier: Strong,
			setup: func(t *testing.T) {
				t.Helper()
				requireUserns(t)
				withHost(t, hostFacts{})
			},
		},
		{
			name: "os",
			tier: OS,
			setup: func(t *testing.T) {
				t.Helper()
				osHost(t)
			},
		},
	} {
		t.Run(rowCase.name, func(t *testing.T) {
			rowCase.setup(t)

			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:   worldBin,
				Limits: Limits{MaxProcs: 64},
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				t.Fatalf("New(MaxProcs=64): %v", err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start(MaxProcs=64): %v", err)
			}
			if sb.Tier() != rowCase.tier {
				t.Fatalf("Tier = %v, want %v", sb.Tier(), rowCase.tier)
			}
			if es, err := sb.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait(MaxProcs=64) = %+v, %v\n%s", es, err, out.String())
			}
			st, err := sb.Stats()
			if err != nil || st.Accounting != AccountingCgroups {
				t.Fatalf("Stats(MaxProcs=64) = %+v, %v; want AccountingCgroups", st, err)
			}

			out.Reset()
			sbFork, err := New(Spec{
				Exec:   worldBin,
				Args:   []string{"fork"},
				Env:    []string{"GOMAXPROCS=1"},
				Limits: Limits{MaxProcs: 6},
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				t.Fatalf("New(MaxProcs=6): %v", err)
			}
			if err := sbFork.Start(context.Background()); err != nil {
				t.Fatalf("Start(MaxProcs=6): %v", err)
			}
			if es, err := sbFork.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait(MaxProcs=6) = %+v, %v\n%s", es, err, out.String())
			}
			if refused := facts(out.String())["fork-refused"]; refused == "" || refused == "0" {
				t.Fatalf("no fork refused under MaxProcs=6: %q", out.String())
			}
			stFork, err := sbFork.Stats()
			if err != nil || stFork.Accounting != AccountingCgroups || stFork.ForksRefused == 0 {
				t.Fatalf("Stats(MaxProcs=6) = %+v, %v; want AccountingCgroups with ForksRefused > 0", stFork, err)
			}
		})
	}
}

func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Errorf("restore cwd %s: %v", orig, err)
		}
	})
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir(%s): %v", dir, err)
	}
}

// TestWithoutRootSubstrateRefusals verifies that when Root == "",
// Strong refuses Exec at/beneath /proc or /dev and WorkDir beneath
// /proc or /dev (direct or via intermediate symlink hops), and both
// Strong and OS refuse any PathGrant or RuntimeDir targeting or hopping
// through /proc or /dev, or (on OS) overlapping the five /dev substrate
// devices by inode.
func TestWithoutRootSubstrateRefusals(t *testing.T) {
	requireTree(t)
	worldBin := filepath.Join(worldTree, "world")
	linkDir := t.TempDir()
	linkToNull := filepath.Join(linkDir, "null-link")
	if err := os.Symlink("/dev/null", linkToNull); err != nil {
		t.Fatal(err)
	}
	linkToProcSelf := filepath.Join(linkDir, "proc-self-link")
	if err := os.Symlink("/proc/self", linkToProcSelf); err != nil {
		t.Fatal(err)
	}
	linkToProc1Exe := filepath.Join(linkDir, "exec-proc-1")
	if err := os.Symlink("/proc/1/exe", linkToProc1Exe); err != nil {
		t.Fatal(err)
	}
	linkToProcSelfExe := filepath.Join(linkDir, "exec-proc-self")
	if err := os.Symlink("/proc/self/exe", linkToProcSelfExe); err != nil {
		t.Fatal(err)
	}
	linkToProcSelfCwd := filepath.Join(linkDir, "proc-self-cwd-hop")
	if err := os.Symlink("/proc/self/cwd", linkToProcSelfCwd); err != nil {
		t.Fatal(err)
	}

	assertRefused := func(t *testing.T, spec Spec, want string) {
		t.Helper()
		sb, err := New(spec)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if err == nil {
			_ = sb.Destroy()
			t.Fatalf("Start succeeded, want ErrUndeliverable (%s)", want)
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), want) {
			t.Fatalf("Start = %v, want ErrUndeliverable containing %q", err, want)
		}
	}
	checkGrantHop := func(t *testing.T) {
		t.Helper()
		safeDir := t.TempDir()
		roDir := t.TempDir()
		chdirForTest(t, safeDir)
		assertRefused(t, Spec{
			Exec:       worldBin,
			WorkDir:    roDir,
			PathGrants: []PathGrant{{Path: linkToProcSelfCwd, Access: ReadWrite}},
		}, "overlaps Linux execution substrate /proc")
	}

	t.Run("strong", func(t *testing.T) {
		requireUserns(t)
		withHost(t, hostFacts{})
		for _, tc := range []struct {
			name string
			spec Spec
			want string
		}{
			{"exec-proc-self-exe", Spec{Exec: "/proc/self/exe"}, "overlaps Linux execution substrate /proc"},
			{"exec-symlink-proc-1-exe", Spec{Exec: linkToProc1Exe}, "overlaps Linux execution substrate /proc"},
			{"exec-symlink-proc-self-exe", Spec{Exec: linkToProcSelfExe}, "overlaps Linux execution substrate /proc"},
			{"exec-dev-null", Spec{Exec: "/dev/null"}, "overlaps Linux execution substrate /dev"},
			{"workdir-under-proc", Spec{Exec: worldBin, WorkDir: "/proc/self"}, "lies beneath Linux execution substrate /proc"},
			{"workdir-symlink-into-proc", Spec{Exec: worldBin, WorkDir: linkToProcSelf}, "lies beneath Linux execution substrate /proc"},
			{"grant-root-slash", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/", Access: ReadOnly}}}, "overlaps Linux execution substrate /proc and /dev"},
			{"grant-proc-self-cwd", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/proc/self/cwd", Access: ReadOnly}}}, "overlaps Linux execution substrate /proc"},
			{"grant-dev-dir", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/dev", Access: ReadOnly}}}, "overlaps Linux execution substrate /dev"},
			{"grant-dev-null", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/dev/null", Access: ReadOnly}}}, "overlaps Linux execution substrate /dev"},
			{"grant-symlink-dev-null", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: linkToNull, Access: ReadOnly}}}, "overlaps Linux execution substrate /dev"},
			{"grant-proc-version", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/proc/version", Access: ReadOnly}}}, "overlaps Linux execution substrate /proc"},
			{"runtimedir-proc-self", Spec{Exec: worldBin, RuntimeDir: "/proc/self"}, "overlaps Linux execution substrate /proc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertRefused(t, tc.spec, tc.want)
			})
		}

		for _, cwdCase := range []struct {
			name string
			dir  string
		}{
			{"from-dev", "/dev"},
			{"from-tempdir", t.TempDir()},
		} {
			t.Run("workdir-hop-proc-self-cwd-"+cwdCase.name, func(t *testing.T) {
				chdirForTest(t, cwdCase.dir)
				assertRefused(t, Spec{Exec: worldBin, WorkDir: linkToProcSelfCwd}, "lies beneath Linux execution substrate /proc")
			})
		}

		t.Run("grant-hop-proc-self-cwd", checkGrantHop)
	})

	t.Run("os", func(t *testing.T) {
		osHost(t)
		for _, tc := range []struct {
			name string
			spec Spec
			want string
		}{
			{"grant-root-slash", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/", Access: ReadOnly}}}, "overlaps Linux execution substrate /proc and /dev"},
			{"grant-proc-self-cwd", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/proc/self/cwd", Access: ReadOnly}}}, "overlaps Linux execution substrate /proc"},
			{"grant-dev-dir", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/dev", Access: ReadOnly}}}, "overlaps Linux execution substrate /dev"},
			{"grant-dev-null", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/dev/null", Access: ReadOnly}}}, "overlaps Linux execution substrate /dev"},
			{"grant-symlink-dev-null", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: linkToNull, Access: ReadOnly}}}, "overlaps Linux execution substrate /dev"},
			{"grant-proc-version", Spec{Exec: worldBin, PathGrants: []PathGrant{{Path: "/proc/version", Access: ReadOnly}}}, "overlaps Linux execution substrate /proc"},
			{"runtimedir-proc-self", Spec{Exec: worldBin, RuntimeDir: "/proc/self"}, "overlaps Linux execution substrate /proc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertRefused(t, tc.spec, tc.want)
			})
		}

		t.Run("grant-hop-proc-self-cwd", checkGrantHop)
	})

	if err := checkSubstrateBinds("/tree", []bind{{Source: "/tree", Target: "/tree"}}); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlaps Linux execution substrate /proc and /dev") {
		t.Fatalf("checkSubstrateBinds(rel == .) = %v, want ErrUndeliverable naming /proc and /dev", err)
	}
	missingSource := filepath.Join(t.TempDir(), "nonexistent-source")
	if err := checkSubstrateBinds("/tree", []bind{{Source: missingSource, Target: "/tree/grant"}}); !errors.Is(err, ErrUndeliverable) {
		t.Fatalf("checkSubstrateBinds(Host == \"\", missing Source) = %v, want ErrUndeliverable", err)
	}
}

// TestWithoutRootInheritedWorkDir verifies that on Linux Strong with
// Root == "" and WorkDir == "", the inherited caller cwd is validated
// against /proc and /dev before cloning and re-entered on the active
// post-bind / post-remount mount before exec.
func TestWithoutRootInheritedWorkDir(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	withHost(t, hostFacts{})
	worldBin := filepath.Join(worldTree, "world")

	t.Run("cwd-in-dev-shm-refused", func(t *testing.T) {
		fi, err := os.Stat("/dev/shm")
		if err != nil || !fi.IsDir() {
			t.Skip("/dev/shm not available as a directory")
		}
		chdirForTest(t, "/dev/shm")
		sb, err := New(Spec{Exec: worldBin})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if err == nil {
			_ = sb.Destroy()
			t.Fatal("Start succeeded from /dev/shm cwd, want ErrUndeliverable")
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "lies beneath Linux execution substrate /dev") {
			t.Fatalf("Start err = %v, want ErrUndeliverable beneath /dev", err)
		}
	})

	t.Run("cwd-in-proc-self-refused", func(t *testing.T) {
		chdirForTest(t, "/proc/self")
		sb, err := New(Spec{Exec: worldBin})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if err == nil {
			_ = sb.Destroy()
			t.Fatal("Start succeeded from /proc/self cwd, want ErrUndeliverable")
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "lies beneath Linux execution substrate /proc") {
			t.Fatalf("Start err = %v, want ErrUndeliverable beneath /proc", err)
		}
	})

	t.Run("cwd-in-readwrite-grant-writable", func(t *testing.T) {
		if _, err := os.Stat("/bin/sh"); err != nil {
			t.Skip("no /bin/sh available")
		}
		rwDir := t.TempDir()
		ungranted := t.TempDir()
		chdirForTest(t, rwDir)
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:       "/bin/sh",
			Args:       []string{"-c", "touch ./rel-ok && if touch " + ungranted + "/deny 2>/dev/null; then exit 1; fi"},
			PathGrants: []PathGrant{{Path: rwDir, Access: ReadWrite}},
			Stdout:     &out,
			Stderr:     &out,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if sb.Tier() != Strong {
			t.Fatalf("Tier = %v, want Strong", sb.Tier())
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v\n%s", es, err, out.String())
		}
		if _, err := os.Stat(filepath.Join(rwDir, "rel-ok")); err != nil {
			t.Fatalf("relative write in ReadWrite cwd missing on host: %v", err)
		}
		if _, err := os.Stat(filepath.Join(ungranted, "deny")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ungranted write unexpectedly existed: %v", err)
		}
	})

	t.Run("symlink-workdir-and-grant-from-dev-cwd", func(t *testing.T) {
		rwDir := t.TempDir()
		linkDir := t.TempDir()
		wdLink := filepath.Join(linkDir, "wd-link")
		if err := os.Symlink(rwDir, wdLink); err != nil {
			t.Fatal(err)
		}
		chdirForTest(t, "/dev")
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:       worldBin,
			Args:       []string{"", wdLink},
			WorkDir:    wdLink,
			PathGrants: []PathGrant{{Path: wdLink, Access: ReadWrite}},
			Stdout:     &out,
			Stderr:     &out,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v\n%s", es, err, out.String())
		}
		f := facts(out.String())
		canonRW, err := canonical(rwDir)
		if err != nil {
			t.Fatal(err)
		}
		if f["cwd"] != canonRW || f["rw-write-err"] != "false" {
			t.Fatalf("cwd=%q (want %q) rw-write-err=%q", f["cwd"], canonRW, f["rw-write-err"])
		}
	})
}

// TestStrongReadOnlyMountsCarryNodev verifies that Strong's read-only
// remounts (without Root, under an unstaged Root, and under a staged
// Root) stamp both ST_RDONLY and ST_NODEV on "/" and on ReadOnly
// directory and file grants, while leaving MountSubstrate's /dev
// pseudo-devices open for character-device I/O (ST_RDONLY without
// ST_NODEV).
func TestStrongReadOnlyMountsCarryNodev(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	withHost(t, hostFacts{})
	worldBin := filepath.Join(worldTree, "world")

	nonNodevDir := func(t *testing.T) string {
		t.Helper()
		var sfs unix.Statfs_t
		if err := unix.Statfs("/var/tmp", &sfs); err == nil && sfs.Flags&unix.ST_NODEV == 0 {
			if d, merr := os.MkdirTemp("/var/tmp", "sandbox-nodev-*"); merr == nil {
				t.Cleanup(func() { _ = os.RemoveAll(d) })
				cd, cerr := canonical(d)
				if cerr != nil {
					t.Fatal(cerr)
				}
				return cd
			}
		}
		cd, err := canonical(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return cd
	}

	for _, mode := range []struct {
		name   string
		rooted bool
		staged bool
	}{
		{"without-root", false, false},
		{"with-root-unstaged", true, false},
		{"with-root-staged", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			roDir := nonNodevDir(t)
			roFileDir := nonNodevDir(t)
			roFile := filepath.Join(roFileDir, "ro.txt")
			if err := os.WriteFile(roFile, []byte("ro"), 0o644); err != nil {
				t.Fatal(err)
			}

			probes := []string{"/", roDir, roFile, "/dev/null"}
			spec := Spec{
				Exec: worldBin,
				Args: append([]string{"statfs"}, probes...),
				PathGrants: []PathGrant{
					{Path: roDir, Access: ReadOnly},
					{Path: roFile, Access: ReadOnly},
				},
			}
			if mode.rooted {
				tree := nonNodevDir(t)
				if err := os.CopyFS(tree, os.DirFS(worldTree)); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(tree, roDir), 0o755); err != nil {
					t.Fatal(err)
				}
				if !mode.staged {
					for _, sub := range []string{"proc", "dev"} {
						if err := os.Mkdir(filepath.Join(tree, sub), 0o555); err != nil {
							t.Fatal(err)
						}
					}
				} else {
					probes = append(probes, "/etc")
				}
				treeROFile := filepath.Join(tree, roFile)
				if err := os.MkdirAll(filepath.Dir(treeROFile), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(treeROFile, nil, 0o644); err != nil {
					t.Fatal(err)
				}
				spec.Root = tree
				spec.Exec = "/world"
				spec.Args = append([]string{"statfs"}, probes...)
			}

			var out bytes.Buffer
			spec.Stdout = &out
			spec.Stderr = &out
			sb, err := New(spec)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if es, err := sb.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait = %+v, %v\n%s", es, err, out.String())
			}
			f := facts(out.String())
			for _, p := range probes {
				want := "rdonly:true,nodev:true"
				if p == "/dev/null" {
					want = "rdonly:true,nodev:false"
				}
				if f[p] != want {
					t.Errorf("statfs(%s) = %q, want %q (output:\n%s)", p, f[p], want, out.String())
				}
			}
		})
	}
}

// TestStrongExecAndWorkDirSymlinkBeforeDotDot verifies that
// checkStrongExecAndWorkDir resolves symlinks before ".." (matching the
// kernel) rather than lexically pre-cleaning stated paths, so a path
// such as "/current/../dev/world" whose "current" symlink jumps into a
// deeper directory "/opt/pkg/v1" resolves to "/opt/pkg/dev/world"
// instead of being falsely rejected as colliding with "/dev".
func TestStrongExecAndWorkDirSymlinkBeforeDotDot(t *testing.T) {
	requireTree(t)
	worldBytes, err := os.ReadFile(filepath.Join(worldTree, "world"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("with-root", func(t *testing.T) {
		tree := worldFixture(t)
		for _, d := range []string{
			filepath.Join(tree, "opt", "pkg", "v1"),
			filepath.Join(tree, "opt", "pkg", "dev", "sub"),
		} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(tree, "opt", "pkg", "dev", "world"), worldBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/opt/pkg/v1", filepath.Join(tree, "current")); err != nil {
			t.Fatal(err)
		}

		spec := Spec{
			Root:    tree,
			Exec:    "/current/../dev/world",
			WorkDir: "/current/../dev/sub",
		}
		w, err := resolveWorld(spec, strongRow(), 0)
		if err != nil {
			t.Fatalf("resolveWorld: %v", err)
		}
		if w.workDir != "/opt/pkg/dev/sub" {
			t.Fatalf("w.workDir = %q, want /opt/pkg/dev/sub", w.workDir)
		}

		var out bytes.Buffer
		spec.Stdout = &out
		spec.Stderr = &out
		sb, err := New(spec)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		startOrSkip(t, sb)
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v\n%s", es, err, out.String())
		}
		f := facts(out.String())
		if f["cwd"] != "/opt/pkg/dev/sub" || f["proc-exe"] != "/opt/pkg/dev/world" {
			t.Fatalf("cwd=%q proc-exe=%q, want /opt/pkg/dev/sub and /opt/pkg/dev/world", f["cwd"], f["proc-exe"])
		}
	})

	t.Run("without-root", func(t *testing.T) {
		tmp, err := canonical(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{
			filepath.Join(tmp, "opt", "pkg", "v1"),
			filepath.Join(tmp, "opt", "pkg", "dev", "sub"),
		} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		toolPath := filepath.Join(tmp, "opt", "pkg", "dev", "tool")
		if err := os.WriteFile(toolPath, worldBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(tmp, "opt", "pkg", "v1"), filepath.Join(tmp, "current")); err != nil {
			t.Fatal(err)
		}

		wantWD := filepath.Join(tmp, "opt", "pkg", "dev", "sub")
		spec := Spec{
			Exec:    tmp + "/current/../dev/tool",
			WorkDir: tmp + "/current/../dev/sub",
		}
		w, err := resolveWorld(spec, strongRow(), 0)
		if err != nil {
			t.Fatalf("resolveWorld(current/..): %v", err)
		}
		if w.workDir != wantWD {
			t.Fatalf("w.workDir = %q, want %q", w.workDir, wantWD)
		}

		// Also verify a deeper symlink jump where filepath.Clean of the
		// stated rootless paths collapses directly to "/dev/tool" and
		// "/dev/sub", while kernel symlink-first traversal stays under tmp.
		depth := len(strings.Split(strings.Trim(tmp, "/"), "/"))
		deepTarget := filepath.Join(tmp, "opt", "pkg") + strings.Repeat("/v", depth+1)
		if err := os.MkdirAll(deepTarget, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(deepTarget, filepath.Join(tmp, "deep")); err != nil {
			t.Fatal(err)
		}
		up := strings.Repeat("../", depth+1)
		deepExec := tmp + "/deep/" + up + "dev/tool"
		deepWD := tmp + "/deep/" + up + "dev/sub"
		if filepath.Clean(deepExec) != "/dev/tool" || filepath.Clean(deepWD) != "/dev/sub" {
			t.Fatalf("lexical clean = (%q, %q), want (/dev/tool, /dev/sub)", filepath.Clean(deepExec), filepath.Clean(deepWD))
		}
		deepSpec := Spec{Exec: deepExec, WorkDir: deepWD}
		wDeep, err := resolveWorld(deepSpec, strongRow(), 0)
		if err != nil {
			t.Fatalf("resolveWorld(deep/..): %v", err)
		}
		if wDeep.workDir != wantWD {
			t.Fatalf("wDeep.workDir = %q, want %q", wDeep.workDir, wantWD)
		}

		var out bytes.Buffer
		deepSpec.Stdout = &out
		deepSpec.Stderr = &out
		sb, err := New(deepSpec)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		startOrSkip(t, sb)
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v\n%s", es, err, out.String())
		}
		f := facts(out.String())
		if f["cwd"] != wantWD || f["proc-exe"] != toolPath {
			t.Fatalf("cwd=%q proc-exe=%q, want %q and %q", f["cwd"], f["proc-exe"], wantWD, toolPath)
		}
	})
}

// Start returns once the target is execed, not when it exits: the
// status pipe closes on exec. A payload that outlives Start by far
// pins it, and the caller's context then ends the run.
func TestStartReturnsAtExec(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	requireUserns(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sb, err := New(Spec{Exec: "/bin/sh", Args: []string{"-c", "sleep 30"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- sb.Start(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return while the payload was still running")
	}
	cancel()
	// A signal death reports the code 128 plus the signal, as a shell
	// would, on every row.
	if es, err := sb.Wait(); err != nil || !es.Signaled || es.Code != 128+int(es.Signal.(syscall.Signal)) {
		t.Fatalf("Wait after cancel: %v %+v, want a signal death with its code 128 plus the signal", err, es)
	}
}

// snapshot lists every entry under dir with its mode, size, and
// modification time — the evidence that a run wrote nothing into the
// tree: a directory created and removed again still bumps its
// parent's mtime.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		fmt.Fprintf(&b, "%s %v %d %d\n", rel, info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Canonical paths, not stated spellings, are what the mount table
// records: a read-only grant stated through a symlinked host path,
// and a Root stated through a symlink, are still delivered read-only.
func TestSymlinkedSpellingsStillReadOnly(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:       "/bin/sh",
		Args:       []string{"-c", "touch " + link + "/x 2>/dev/null && echo grant=writable || echo grant=readonly"},
		PathGrants: []PathGrant{{Path: link, Access: ReadOnly}},
		Stdout:     &out,
		Stderr:     &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %v %+v %s", err, es, out.String())
	}
	if !strings.Contains(out.String(), "grant=readonly") {
		t.Fatalf("read-only grant through a symlinked host path: %q", out.String())
	}
	// A ReadWrite grant stated through a symlinked host path binds at
	// its canonical target so RemountHostReadOnly preserves writability
	// there while ungranted host paths remain read-only.
	ungranted := t.TempDir()
	out.Reset()
	sb, err = New(Spec{
		Exec:       "/bin/sh",
		Args:       []string{"-c", "touch " + link + "/rw-ok && echo grant=writable; (touch " + ungranted + "/x 2>/dev/null && echo host=writable || echo host=readonly)"},
		PathGrants: []PathGrant{{Path: link, Access: ReadWrite}},
		Stdout:     &out,
		Stderr:     &out,
	})
	if err != nil {
		t.Fatalf("New(ReadWrite symlink): %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait(ReadWrite symlink): %v %+v %s", err, es, out.String())
	}
	if !strings.Contains(out.String(), "grant=writable") || !strings.Contains(out.String(), "host=readonly") {
		t.Fatalf("read-write grant through a symlinked host path: %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(real, "rw-ok")); err != nil {
		t.Fatalf("symlinked ReadWrite grant file missing in canonical target: %v", err)
	}
	// Two spellings of one directory, or a link into another grant's
	// subtree, are overlapping intents however they are spelled.
	sub := filepath.Join(real, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, grants := range map[string][]PathGrant{
		"alias":       {{Path: real, Access: ReadWrite}, {Path: link, Access: ReadOnly}},
		"alias above": {{Path: sub, Access: ReadWrite}, {Path: link, Access: ReadOnly}},
	} {
		sb, err := New(Spec{Exec: "/bin/sh", Args: []string{"-c", "true"}, PathGrants: grants})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlap") {
			t.Fatalf("%s: %v", name, err)
		}
	}

	roHost := t.TempDir()
	tree := worldFixture(t, roHost)
	treeLink := filepath.Join(t.TempDir(), "tree")
	if err := os.Symlink(tree, treeLink); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	sb, err = New(Spec{
		Exec:       "/world",
		Args:       []string{roHost},
		Root:       treeLink,
		PathGrants: []PathGrant{{Path: roHost, Access: ReadOnly}},
		Stdout:     &out,
		Stderr:     &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %v %+v %s", err, es, out.String())
	}
	if f := facts(out.String()); f["ro-write-err"] != "true" || f["write-root-err"] != "true" {
		t.Fatalf("symlinked Root: %q", out.String())
	}
}

// The entrypoint and working directory resolve inside the tree the
// way the pivoted process resolves them: through absolute symlinks
// re-rooted at the tree, through relative ones, and with ".." clamped
// at the tree — while a target the tree does not hold is refused.
func TestEntrypointResolvesInTree(t *testing.T) {
	tree := worldFixture(t)
	if err := os.MkdirAll(filepath.Join(tree, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(tree, "world"), filepath.Join(tree, "usr", "bin", "world")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin", filepath.Join(tree, "bin")); err != nil { // absolute, image-style
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "usr", "local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin", filepath.Join(tree, "usr", "local", "bin")); err != nil { // absolute, below the top level
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(tree, "sbin")); err != nil { // relative, Debian-style
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../usr/bin/world", filepath.Join(tree, "etc", "escaper")); err != nil { // ".." past the root clamps
		t.Fatal(err)
	}
	for _, exec := range []string{"/bin/world", "/sbin/world", "/usr/local/bin/world", "/etc/escaper", "/usr/../usr/bin/world"} {
		t.Run(exec, func(t *testing.T) {
			var out bytes.Buffer
			sb, err := New(Spec{Exec: exec, Root: tree, WorkDir: "/bin", Stdout: &out, Stderr: &out})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			startOrSkip(t, sb)
			if es, err := sb.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait: %v %+v %s", err, es, out.String())
			}
			// The working directory is stated through the absolute symlink and
			// resolves, as the kernel reports it, to the real directory.
			if f := facts(out.String()); f["cwd"] != "/usr/bin" {
				t.Fatalf("cwd = %q", f["cwd"])
			}
		})
	}
	// ".." after a symlink applies to the link's target, not to the
	// spelled path: with /a/b -> /x/y the kernel runs /x/c for
	// "/a/b/../c" even when a decoy /a/c exists, and refuses when only
	// the decoy does.
	if err := os.MkdirAll(filepath.Join(tree, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "x", "y"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/x/y", filepath.Join(tree, "a", "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "a", "c"), []byte("decoy"), 0o644); err != nil {
		t.Fatal(err)
	}
	sb, err := New(Spec{Exec: "/a/b/../c", Root: tree})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "exec /a/b/../c is not in the tree") {
		t.Fatalf("dotdot across a symlink with only the decoy present: %v", err)
	}
	if err := os.Link(filepath.Join(tree, "usr", "bin", "world"), filepath.Join(tree, "x", "c")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sb, err = New(Spec{Exec: "/a/b/../c", Root: tree, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("dotdot across a symlink: %v %+v %s", err, es, out.String())
	}

	if err := os.Symlink("/nowhere/world", filepath.Join(tree, "dangling")); err != nil {
		t.Fatal(err)
	}
	sb, err = New(Spec{Exec: "/dangling", Root: tree})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "exec /dangling is not in the tree") {
		t.Fatalf("dangling entrypoint: %v", err)
	}
}

// The Strong row's hardening, observed from inside a Root world: every
// capability set and the bounding set are empty even though the
// process is the namespace's mapped root, no_new_privs is set, and
// the syscalls the row denies fail with EPERM — the mount table, the
// namespace, its identity, and the observation primitives.
func TestStrongHardening(t *testing.T) {
	requireTree(t)
	var out bytes.Buffer
	sb, err := New(Spec{Exec: "/world", Root: worldTree, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %v %+v %s", err, es, out.String())
	}
	f := facts(out.String())
	if f["caps"] != "e0/0,p0/0,i0/0" {
		t.Errorf("capability sets = %s, want all empty", f["caps"])
	}
	if f["bounding"] != "0" {
		t.Errorf("bounding set holds %s capabilities, want 0", f["bounding"])
	}
	if f["nnp"] != "1 err=false" {
		t.Errorf("no_new_privs = %s, want 1", f["nnp"])
	}
	// Two kinds of witness: syscalls only the filter refuses (no
	// capability governs them, so their EPERM is the filter's alone)
	// and syscalls the capability drop already refuses, where the
	// filter is defense in depth.
	for _, sc := range []string{"unshare", "keyctl", "io_uring_setup", "perf_event_open", "process_vm_readv", "request_key", "clock_adjtime"} {
		if f[sc] != "operation not permitted" {
			t.Errorf("%s = %q, want EPERM from the filter", sc, f[sc])
		}
	}
	for _, sc := range []string{"sethostname", "mount", "ptrace"} {
		if f[sc] != "operation not permitted" {
			t.Errorf("%s = %q, want EPERM (capability drop, filter behind it)", sc, f[sc])
		}
	}
}

// A payload built for a foreign machine is refused before anything
// runs: the row runs the native ABI only, and the entrypoint's ELF
// header says so up front.
func TestForeignABIRefused(t *testing.T) {
	requireTree(t)
	foreign := map[string]string{"amd64": "386", "arm64": "arm"}[runtime.GOARCH]
	if foreign == "" {
		t.Skipf("no foreign 32-bit ABI to exercise on %s", runtime.GOARCH)
	}
	tree := worldFixture(t)
	build := exec.Command("go", "build", "-o", filepath.Join(tree, "world32"), "testdata/world/main.go")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOARCH="+foreign)
	if out, err := build.CombinedOutput(); err != nil {
		// The toolchain cross-compiles every architecture it ships:
		// a failure is a broken harness, never a skip.
		t.Fatalf("cannot build the %s probe here: %v\n%s", foreign, err, out)
	}
	for name, spec := range map[string]Spec{
		"under a root": {Exec: "/world32", Root: tree},
		"host path":    {Exec: filepath.Join(tree, "world32")},
	} {
		sb, err := New(spec)
		if err != nil {
			t.Fatalf("%s: New: %v", name, err)
		}
		err = sb.Start(context.Background())
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "built for") {
			t.Fatalf("%s: foreign-machine entrypoint: %v, want ErrUndeliverable naming the machine", name, err)
		}
	}
}

// An entrypoint the parent cannot read — execute-only, as a shared
// tree owned elsewhere can be — still starts: execve needs no read
// permission, and the machine check refuses only what it read.
func TestExecOnlyEntrypointStarts(t *testing.T) {
	requireTree(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads through permission bits")
	}
	tree := worldFixture(t)
	if err := os.Chmod(filepath.Join(tree, "world"), 0o111); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	sb, err := New(Spec{Exec: "/world", Root: tree, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("exec-only entrypoint: %v %+v %s", err, es, out.String())
	}
}

// A native payload that switches ABI at run time — one int 0x80 call
// from a 64-bit program — is killed at that call by the arch guard,
// after running fine through the native ABI.
func TestForeignABICallKilled(t *testing.T) {
	requireTree(t)
	if runtime.GOARCH != "amd64" {
		t.Skip("the ABI-switching stub is amd64 assembly")
	}
	tree := worldFixture(t)
	build := exec.Command("go", "build", "-o", filepath.Join(tree, "abiswitch"), "./testdata/abiswitch")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the ABI-switching stub: %v\n%s", err, out)
	}
	var out bytes.Buffer
	sb, err := New(Spec{Exec: "/abiswitch", Root: tree, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	es, err := sb.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if !strings.Contains(out.String(), "alive") || !es.Signaled || es.Signal != syscall.SIGSYS {
		t.Fatalf("ABI switch ended %+v with output %q, want the native run then death by SIGSYS", es, out.String())
	}
}

// Every name the deny list spells exists on at least one supported
// architecture; every policy assembles on every supported architecture;
// and a table without a name simply omits it (the i386 table lacks
// kexec_file_load, the 64-bit tables lack the time64 spellings).
func TestPolicyNamesResolve(t *testing.T) {
	tables := nslinux.SupportedArches()
	for _, group := range strongDenied() {
		for _, name := range group {
			found := false
			for _, tb := range tables {
				if _, ok := tb.SyscallNum(name); ok {
					found = true
				}
			}
			if !found {
				t.Errorf("%s is not a syscall on any supported architecture", name)
			}
		}
	}
	native, err := nslinux.NativeArch()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strongSeccompPolicy(native).Assemble(native); err != nil {
		t.Fatalf("native policy does not assemble: %v", err)
	}
	for _, tb := range tables {
		for _, pol := range []nslinux.SeccompPolicy{strongSeccompPolicy(tb), osSeccompPolicy(tb, false), osSeccompPolicy(tb, true)} {
			for _, g := range pol.Groups {
				if len(g.Names)+len(g.Conditionals) == 0 {
					t.Errorf("%s policy carries an empty group", tb.Name)
				}
				for _, n := range g.Conditionals {
					if _, ok := tb.SyscallNum(n.Name); !ok {
						t.Errorf("%s policy names %s, which %s lacks", tb.Name, n.Name, tb.Name)
					}
				}
				for _, n := range g.Names {
					if _, ok := tb.SyscallNum(n); !ok {
						t.Errorf("%s policy names %s, which %s lacks", tb.Name, n, tb.Name)
					}
				}
			}
			insns, err := pol.Assemble(tb)
			if err != nil {
				t.Errorf("%s policy does not assemble: %v", tb.Name, err)
				continue
			}
			vm, err := bpf.NewVM(insns)
			if err != nil {
				t.Errorf("%s assembled policy rejected by bpf.NewVM: %v", tb.Name, err)
				continue
			}
			// Simulate mount(2) (denied with EPERM on every policy) and read(2)
			// (allowed on every policy) across all four architectures.
			mountNR, _ := tb.SyscallNum("mount")
			readNR, _ := tb.SyscallNum("read")
			if got := evalSeccompVM(t, vm, mountNR, tb.AuditID, 0); got != nslinux.ActionErrno {
				t.Errorf("%s policy VM on mount: got %#x, want ActionErrno (%#x)", tb.Name, got, nslinux.ActionErrno)
			}
			if got := evalSeccompVM(t, vm, readNR, tb.AuditID, 0); got != nslinux.ActionAllow {
				t.Errorf("%s policy VM on read: got %#x, want ActionAllow (%#x)", tb.Name, got, nslinux.ActionAllow)
			}
		}
		// Simulate network-denied osSeccompPolicy on socket(AF_UNIX),
		// socket(AF_INET), socket(AF_UNIX | 1<<32), and (on i386) socketcall.
		netInsns, err := osSeccompPolicy(tb, false).Assemble(tb)
		if err != nil {
			t.Fatalf("%s osSeccompPolicy(false) Assemble: %v", tb.Name, err)
		}
		netVM, err := bpf.NewVM(netInsns)
		if err != nil {
			t.Fatalf("%s osSeccompPolicy(false) NewVM: %v", tb.Name, err)
		}
		sockNR, _ := tb.SyscallNum("socket")
		refused := nslinux.ErrnoAction(unix.EAFNOSUPPORT)
		if got := evalSeccompVM(t, netVM, sockNR, tb.AuditID, unix.AF_UNIX); got != nslinux.ActionAllow {
			t.Errorf("%s socket(AF_UNIX): got %#x, want ActionAllow", tb.Name, got)
		}
		if got := evalSeccompVM(t, netVM, sockNR, tb.AuditID, unix.AF_INET); got != refused {
			t.Errorf("%s socket(AF_INET): got %#x, want EAFNOSUPPORT (%#x)", tb.Name, got, refused)
		}
		if got := evalSeccompVM(t, netVM, sockNR, tb.AuditID, uint64(unix.AF_UNIX)|(1<<32)); got != refused {
			t.Errorf("%s socket(AF_UNIX|1<<32): got %#x, want EAFNOSUPPORT (%#x)", tb.Name, got, refused)
		}
		if scNR, ok := tb.SyscallNum("socketcall"); ok {
			if got := evalSeccompVM(t, netVM, scNR, tb.AuditID, 1); got != refused {
				t.Errorf("%s socketcall(SYS_SOCKET): got %#x, want EAFNOSUPPORT", tb.Name, got)
			}
			if got := evalSeccompVM(t, netVM, scNR, tb.AuditID, 8); got != refused {
				t.Errorf("%s socketcall(SYS_SOCKETPAIR): got %#x, want EAFNOSUPPORT", tb.Name, got)
			}
			if got := evalSeccompVM(t, netVM, scNR, tb.AuditID, 3); got != nslinux.ActionAllow {
				t.Errorf("%s socketcall(SYS_CONNECT): got %#x, want ActionAllow", tb.Name, got)
			}
		}
	}
	for _, g := range strongSeccompPolicy(nslinux.ArchI386()).Groups {
		for _, n := range g.Names {
			if n == "kexec_file_load" {
				t.Error("kexec_file_load kept in the i386 policy, where it does not exist")
			}
		}
	}
	for _, a64 := range []nslinux.Arch{nslinux.ArchX86_64(), nslinux.ArchAArch64()} {
		for _, g := range strongSeccompPolicy(a64).Groups {
			for _, n := range g.Names {
				if n == "clock_settime64" || n == "clock_adjtime64" {
					t.Errorf("%s kept in the 64-bit %s policy, where it does not exist", n, a64.Name)
				}
			}
		}
	}
	// An ABI multiplexing the socket calls through socketcall refuses
	// the socket and socketpair calls whole, by call number.
	var calls []uint64
	for _, g := range osSeccompPolicy(nslinux.ArchI386(), false).Groups {
		for _, n := range g.Conditionals {
			if n.Name == "socketcall" && len(n.Conditions) == 1 && n.Conditions[0].Op == nslinux.Equal {
				calls = append(calls, n.Conditions[0].Value)
			}
		}
	}
	if fmt.Sprint(calls) != "[1 8]" {
		t.Errorf("i386 network denial refuses socketcall calls %v, want [1 8] (socket, socketpair)", calls)
	}
	if got := osSeccompPolicy(nslinux.ArchX86_64(), false).Groups; len(got) != len(strongSeccompPolicy(nslinux.ArchX86_64()).Groups)+1 {
		t.Errorf("x86_64 network denial adds %d groups to the Strong policy, want 1", len(got)-len(strongSeccompPolicy(nslinux.ArchX86_64()).Groups))
	}
}

func evalSeccompVM(tb testing.TB, vm *bpf.VM, nr, auditArch uint32, arg0 uint64) uint32 {
	tb.Helper()
	var pkt [64]byte
	binary.BigEndian.PutUint32(pkt[0:4], nr)
	binary.BigEndian.PutUint32(pkt[4:8], auditArch)
	binary.BigEndian.PutUint32(pkt[16:20], uint32(arg0))
	binary.BigEndian.PutUint32(pkt[20:24], uint32(arg0>>32))
	out, err := vm.Run(pkt[:])
	if err != nil {
		tb.Fatalf("vm.Run: %v", err)
	}
	return uint32(out)
}

// Hardening does not depend on a Root: the host-view world is just as
// capability-free and filtered.
func TestHardeningWithoutRoot(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/bin/sh",
		Args:   []string{"-c", "grep -E '^(CapEff|CapBnd|NoNewPrivs):' /proc/self/status | tr -d '\\t' | tr '\\n' ' '"},
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %v %+v %s", err, es, out.String())
	}
	// The capability and no_new_privs lines are the load-bearing
	// witnesses; a "Seccomp:2" line would be inherited from any filter
	// the host already runs the tests under, so it proves nothing here.
	got := out.String()
	for _, want := range []string{"CapEff:0000000000000000", "CapBnd:0000000000000000", "NoNewPrivs:1"} {
		if !strings.Contains(got, want) {
			t.Errorf("status lacks %s: %q", want, got)
		}
	}
}

// Network is denied unless granted: the default world holds a
// loopback and nothing else and cannot dial out; a granted world
// shares the host's interfaces. Both halves need a host with an
// interface beyond loopback — on one without, neither assertion could
// tell a fresh namespace from the host's, so both skip.
func TestNetworkGrant(t *testing.T) {
	requireTree(t)
	host, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(host) < 2 {
		t.Skip("the host has no interface beyond loopback; a fresh namespace would look like the host")
	}
	run := func(network bool) map[string]string {
		var out bytes.Buffer
		sb, err := New(Spec{Exec: "/world", Root: worldTree, Network: network, Stdout: &out, Stderr: &out})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		startOrSkip(t, sb)
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait: %v %+v %s", err, es, out.String())
		}
		return facts(out.String())
	}
	denied := run(false)
	if denied["ifaces"] != "lo" || denied["dial-err"] != "true" {
		t.Errorf("denied network: interfaces %q, dial-err %s; want lo alone and a failed dial", denied["ifaces"], denied["dial-err"])
	}
	if got := run(true)["ifaces"]; got == "lo" || got == "" {
		t.Errorf("granted network sees interfaces %q, want the host's", got)
	}
}

// cgroupPlacement says whether this host affords cgroup placement
// for the memory and pids controllers — a fact an arm that runs
// either way branches on; a probe that cannot answer is a broken
// harness.
func cgroupPlacement(t testing.TB) bool {
	t.Helper()
	available, err := placementSupported(context.Background(), nslinux.DefaultHierarchy())
	if err != nil {
		t.Fatalf("cgroup probe: %v", err)
	}
	return available
}

// requireCgroups skips an arm that needs cgroup placement where the
// host affords none — unless SANDBOX_TEST_REQUIRE_CGROUPS demands the
// arms, in which case the host fails instead.
func requireCgroups(t testing.TB) {
	t.Helper()
	if !cgroupPlacement(t) {
		testdemand.Live(t, "SANDBOX_TEST_REQUIRE_CGROUPS", "cgroup placement is unavailable here")
	}
}

// The two demands fail where the host cannot deliver and the variable
// is set, and skip where it is not: the wiring of each surface's
// unavailability into the one rule, pinned by forcing it.
func TestDemandsFailWhereTheHostCannot(t *testing.T) {
	prev := usernsUnavailable
	usernsUnavailable = "forced for the test"
	t.Cleanup(func() { usernsUnavailable = prev })
	t.Setenv("SANDBOX_TEST_REQUIRE_USERNS", "1")
	if r := testdemand.Observe(func(t testing.TB) { requireUserns(t) }); r.Ran || !strings.Contains(r.FailureText, "SANDBOX_TEST_REQUIRE_USERNS is set and user namespaces are unavailable here: forced for the test") {
		t.Errorf("a demanded Strong row the host cannot deliver: %+v", r)
	}
	t.Setenv("SANDBOX_TEST_REQUIRE_USERNS", "")
	if r := testdemand.Observe(func(t testing.TB) { requireUserns(t) }); r.Ran || r.FailureText != "" || !strings.Contains(r.SkipText, "forced for the test") {
		t.Errorf("an undemanded Strong row the host cannot deliver: %+v", r)
	}

	h := nslinux.DefaultHierarchy()
	key := placementKey(h)
	placements.mu.Lock()
	saved, had := placements.results[key]
	if placements.results == nil {
		placements.results = map[string]probeResult[bool]{}
	}
	placements.results[key] = probeResult[bool]{value: false}
	placements.mu.Unlock()
	t.Cleanup(func() {
		placements.mu.Lock()
		defer placements.mu.Unlock()
		if had {
			placements.results[key] = saved
		} else {
			delete(placements.results, key)
		}
	})
	t.Setenv("SANDBOX_TEST_REQUIRE_CGROUPS", "1")
	if r := testdemand.Observe(func(t testing.TB) { requireCgroups(t) }); r.Ran || !strings.Contains(r.FailureText, "SANDBOX_TEST_REQUIRE_CGROUPS is set and cgroup placement is unavailable here") {
		t.Errorf("demanded cgroup placement the host cannot deliver: %+v", r)
	}
	t.Setenv("SANDBOX_TEST_REQUIRE_CGROUPS", "")
	if r := testdemand.Observe(func(t testing.TB) { requireCgroups(t) }); r.Ran || r.FailureText != "" || r.SkipText == "" {
		t.Errorf("undemanded cgroup placement the host cannot deliver: %+v", r)
	}
}

// The memory bound stops a runaway allocator, and the run reports
// which accounting did it: under cgroups a kill counted in the
// cgroup's events, under rlimits an allocation refused and the
// payload's own failure (docs/specs/sandbox.md, "Bounded means
// bounded").
func TestMemoryBound(t *testing.T) {
	requireTree(t)
	cgroups := cgroupPlacement(t)
	if !cgroups {
		// The arm degrades to the rlimits row — unless the counters
		// were demanded of this host.
		testdemand.Degrade(t, "SANDBOX_TEST_REQUIRE_CGROUPS", "cgroup placement is unavailable here")
	}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/world",
		Args:   []string{"hog"},
		Root:   worldTree,
		Limits: Limits{MemoryBytes: 64 << 20},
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
	st, err := sb.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if strings.Contains(out.String(), "hogged=256") {
		t.Fatalf("the hog finished under a 64 MiB bound (accounting %s)", st.Accounting)
	}
	if cgroups {
		if !strings.Contains(out.String(), "hog-start") {
			t.Fatalf("the payload never started under the cgroup bound: %+v %q", es, out.String())
		}
		if st.Accounting != AccountingCgroups || st.MemoryKills == 0 || !es.Signaled || es.Signal != syscall.SIGKILL {
			t.Fatalf("cgroups bound: accounting %s, kills %d, exit %+v", st.Accounting, st.MemoryKills, es)
		}
		if st.MemoryPeakBytes == 0 || st.MemoryPeakBytes > 64<<20+4<<20 {
			t.Errorf("memory peak %d, want a value at or under the bound", st.MemoryPeakBytes)
		}
		return
	}
	// Under rlimits an address-space cap this small refuses a Go
	// payload its start, which is the bound enforced at the
	// coarseness it has (Limits.MemoryBytes); the allocation-refused
	// shape is pinned by TestMemoryBoundRlimitsRefusesAllocation.
	if st.Accounting != AccountingRlimits || es.Code == 0 {
		t.Fatalf("rlimits bound: accounting %s, exit %+v", st.Accounting, es)
	}
}

// Under rlimits a payload that fits the address-space cap starts, and
// an allocation past it is refused: a shell whose dd asks for a
// 64 MiB buffer under a 32 MiB cap fails after starting.
func TestMemoryBoundRlimitsRefusesAllocation(t *testing.T) {
	if cgroupPlacement(t) {
		t.Skip("cgroup placement available: the rlimits arm is not selected here")
	}
	for _, bin := range []string{"/bin/sh", "/bin/dd"} {
		if _, err := os.Stat(bin); err != nil {
			t.Skipf("no %s", bin)
		}
	}
	var out bytes.Buffer
	largeEnv := make([]string, 0, 200)
	pad := strings.Repeat("x", 160)
	for i := range 200 {
		largeEnv = append(largeEnv, fmt.Sprintf("SANDBOX_RLIMIT_PAD_%03d=%s", i, pad))
	}
	sb, err := New(Spec{
		Exec:   "/bin/sh",
		Args:   []string{"-c", "echo started; dd if=/dev/zero of=/dev/null bs=64M count=1 2>&1 && echo allocated"},
		Env:    largeEnv,
		Limits: Limits{MemoryBytes: 32 << 20},
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if _, err := sb.Wait(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "started") || strings.Contains(got, "allocated") {
		t.Fatalf("rlimits memory bound: %q, want the shell to start and the 64 MiB buffer to be refused", got)
	}
	if st, _ := sb.Stats(); st.Accounting != AccountingRlimits {
		t.Fatalf("accounting %s", st.Accounting)
	}
}

// The process-count bound refuses forks beyond it: the payload's own
// runtime fits under six — its parallelism pinned to one, a Go
// runtime otherwise starting a thread per processor of the host —
// and its forks are refused — counted by the kernel under cgroups,
// and by the payload alone under rlimits, which current kernels
// count within the sandbox's user namespace.
func TestProcessBound(t *testing.T) {
	requireTree(t)
	cgroups := cgroupPlacement(t)
	if !cgroups {
		// The arm degrades to the rlimits row — unless the counters
		// were demanded of this host.
		testdemand.Degrade(t, "SANDBOX_TEST_REQUIRE_CGROUPS", "cgroup placement is unavailable here")
	}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/world",
		Args:   []string{"fork"},
		Env:    []string{"GOMAXPROCS=1"},
		Root:   worldTree,
		Limits: Limits{MaxProcs: 6},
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
	st, err := sb.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if cgroups {
		if es.Code != 0 {
			t.Fatalf("payload under the cgroup bound: %+v %s", es, out.String())
		}
		if refused := facts(out.String())["fork-refused"]; refused == "0" || refused == "" {
			t.Fatalf("no fork refused under a bound of 6: %q", out.String())
		}
		if st.Accounting != AccountingCgroups || st.ForksRefused == 0 {
			t.Fatalf("cgroups: accounting %s, forks refused %d", st.Accounting, st.ForksRefused)
		}
		return
	}
	if st.Accounting != AccountingRlimits {
		t.Fatalf("rlimits: accounting %s", st.Accounting)
	}
	if !kernelAtLeast(5, 14) {
		t.Skip("RLIMIT_NPROC is counted per user namespace since kernel 5.14; older kernels count the user's tasks host-wide")
	}
	if es.Code != 0 {
		t.Fatalf("payload under RLIMIT_NPROC=6: %+v %s", es, out.String())
	}
	if refused := facts(out.String())["fork-refused"]; refused == "0" || refused == "" {
		t.Fatalf("no fork refused under RLIMIT_NPROC=6: %q", out.String())
	}
}

// Destroy on a running placed run kills it through the cgroup, reaps
// it, and releases the cgroup; Wait afterwards returns the outcome.
func TestDestroyReleasesCgroup(t *testing.T) {
	requireTree(t)
	requireCgroups(t)
	sb, err := New(Spec{Exec: "/world", Args: []string{"sleep"}, Root: worldTree, Limits: Limits{MaxProcs: 8}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	dir := sb.(*linuxSandbox).bounds.cgroup.Dir
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cgroup %s survives Destroy: %v", dir, err)
	}
	es, err := sb.Wait()
	if err != nil || !es.Signaled {
		t.Fatalf("Wait after Destroy: %v %+v", err, es)
	}
	if err := sb.Destroy(); err != nil {
		t.Fatalf("second Destroy: %v", err)
	}
}

// A Start refused after the cgroup was created and the child cloned
// — here an entrypoint the init cannot exec — leaves no accounting
// behind, no cgroup, and no tier.
func TestStatsAfterRefusedStart(t *testing.T) {
	requireTree(t)
	requireCgroups(t)
	tree := worldFixture(t)
	if err := os.Chmod(filepath.Join(tree, "world"), 0o644); err != nil {
		t.Fatal(err)
	}
	sb, err := New(Spec{Exec: "/world", Root: tree, Limits: Limits{MemoryBytes: 64 << 20}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "exec /world") {
		t.Fatalf("Start: %v", err)
	}
	if st, err := sb.Stats(); err != nil || st.Accounting != AccountingNone {
		t.Fatalf("Stats after a refused Start = %+v, %v", st, err)
	}
	if sb.Tier() != None {
		t.Fatalf("Tier after a refused Start = %v", sb.Tier())
	}
	if leaked := runCgroups(t); len(leaked) > 0 {
		t.Fatalf("a refused Start left its cgroup behind: %v", leaked)
	}
}

// runCgroups lists this process's run cgroups still standing
// anywhere on the caller's ancestry — every directory Create may
// place in.
func runCgroups(t *testing.T) []string {
	t.Helper()
	h := nslinux.DefaultHierarchy()
	self, err := h.SelfDir()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for dir := self; strings.HasPrefix(dir, h.Root); dir = filepath.Dir(dir) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), fmt.Sprintf("sandbox-%d-", os.Getpid())) {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
		if dir == h.Root {
			break
		}
	}
	return out
}

// A cgroup that Wait could not release yet is released by Destroy:
// the cgroup stays owned across the failed release and Destroy after
// Wait retries it.
func TestDestroyRetriesRelease(t *testing.T) {
	requireCgroups(t)
	cg, err := nslinux.DefaultHierarchy().Create(cgroupName("sandbox"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(cg.Dir) })
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	s := &linuxSandbox{cmd: cmd, bounds: bounds{accounting: AccountingCgroups, cgroup: cg}}
	s.outcome.begin()
	s.outcome.end(ExitStatus{}, nil) // reaped already
	if err := s.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(cg.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cgroup %s survives Destroy after Wait: %v", cg.Dir, err)
	}
	if s.bounds.cgroup != nil {
		t.Fatal("released cgroup still owned")
	}
}

// A run with no limits stated has no accounting to report; one with
// only rlimit-shaped limits reports rlimits without touching cgroups.
func TestAccountingReported(t *testing.T) {
	requireTree(t)
	sb, err := New(Spec{Exec: "/world", Root: worldTree})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if _, err := sb.Wait(); err != nil {
		t.Fatal(err)
	}
	if st, _ := sb.Stats(); st.Accounting != AccountingNone {
		t.Errorf("no limits: accounting %s", st.Accounting)
	}
	sb, err = New(Spec{Exec: "/world", Root: worldTree, Limits: Limits{CPUSeconds: 60, MaxFiles: 64}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startOrSkip(t, sb)
	if _, err := sb.Wait(); err != nil {
		t.Fatal(err)
	}
	if st, _ := sb.Stats(); st.Accounting != AccountingRlimits {
		t.Errorf("cpu/files limits: accounting %s", st.Accounting)
	}
}

// Cancellation ends a placed run through the cgroup's kill, and the
// cgroup is gone once Wait returns.
func TestCancelKillsPlacedRun(t *testing.T) {
	requireTree(t)
	requireCgroups(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sb, err := New(Spec{Exec: "/world", Args: []string{"sleep"}, Root: worldTree, Limits: Limits{MaxProcs: 8}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	requireUserns(t)
	if err := sb.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	dir := sb.(*linuxSandbox).bounds.cgroup.Dir
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("placed run has no cgroup: %v", err)
	}
	cancel()
	es, err := sb.Wait()
	if err != nil || !es.Signaled {
		t.Fatalf("Wait after cancel: %v %+v", err, es)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cgroup %s survives Wait: %v", dir, err)
	}
}

// selectBounds maps limits to accounting without a hierarchy where
// none is needed, and to rlimits where the hierarchy affords no
// cgroup, never dropping a stated limit.
func TestSelectBounds(t *testing.T) {
	none := &nslinux.Hierarchy{Root: t.TempDir(), ProcMounts: filepath.Join(t.TempDir(), "mounts"), ProcSelfCgroup: filepath.Join(t.TempDir(), "cg")}
	if err := os.WriteFile(none.ProcMounts, []byte("proc /proc proc rw 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := selectBounds(context.Background(), Limits{}, none)
	if err != nil || b.accounting != AccountingNone || len(b.rlimits) != 0 || b.cgroup != nil {
		t.Fatalf("no limits: %+v %v", b, err)
	}
	b, err = selectBounds(context.Background(), Limits{CPUSeconds: 5, MaxFiles: 7}, none)
	if err != nil || b.accounting != AccountingRlimits || len(b.rlimits) != 1 || b.rlimits[0].Resource != unix.RLIMIT_CPU || len(b.late) != 1 || b.late[0].Resource != unix.RLIMIT_NOFILE || b.late[0].Cur != 7 || b.cgroup != nil {
		t.Fatalf("rlimit-shaped limits: %+v %v", b, err)
	}
	b, err = selectBounds(context.Background(), Limits{MemoryBytes: 1 << 20, MaxProcs: 3, CPUSeconds: 5}, none)
	if err != nil || b.accounting != AccountingRlimits || b.cgroup != nil {
		t.Fatalf("no cgroups: %+v %v", b, err)
	}
	var early []int
	for _, rl := range b.rlimits {
		early = append(early, rl.Resource)
	}
	if len(early) != 1 || early[0] != unix.RLIMIT_CPU {
		t.Fatalf("early rlimits = %v, want CPU alone", early)
	}
	// The process-count and address-space bounds land last, with
	// RLIMIT_AS final so no subsequent late setrlimit runs under a
	// lowered address-space cap.
	if len(b.late) != 2 || b.late[0].Resource != unix.RLIMIT_NPROC || b.late[0].Cur != 3 || b.late[1].Resource != unix.RLIMIT_AS || b.late[1].Cur != 1<<20 {
		t.Fatalf("late rlimits = %+v, want NPROC 3 then AS 1 MiB", b.late)
	}
}

func TestLateRlimitFailureUnderSmallMemoryBoundPreservesEPERM(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("CAP_SYS_RESOURCE may permit raising hard RLIMIT_NPROC")
	}
	var curNproc syscall.Rlimit
	if err := syscall.Getrlimit(unix.RLIMIT_NPROC, &curNproc); err != nil {
		t.Fatalf("getrlimit NPROC: %v", err)
	}
	if curNproc.Max == ^uint64(0) {
		t.Skip("RLIMIT_NPROC hard limit is RLIM_INFINITY")
	}
	if cgroupPlacement(t) {
		prev := setMemoryMax
		setMemoryMax = func(c *nslinux.Cgroup, bytes uint64) error {
			return fmt.Errorf("%w: forced rlimit fallback", nslinux.ErrSwapUnaccounted)
		}
		t.Cleanup(func() { setMemoryMax = prev })
		// Ensure swapPossible returns true even if the host has an empty /proc/swaps.
		if data, err := os.ReadFile("/proc/swaps"); err != nil || len(data) == 0 {
			t.Skip("no /proc/swaps to force swap-unaccounted rlimit fallback")
		}
	}
	largeEnv := make([]string, 0, 200)
	pad := strings.Repeat("y", 160)
	for i := range 200 {
		largeEnv = append(largeEnv, fmt.Sprintf("SANDBOX_LATE_PAD_%03d=%s", i, pad))
	}
	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:    "/bin/true",
		Env:     largeEnv,
		MinTier: Minimal,
		Network: true,
		Limits: Limits{
			MemoryBytes: 4096,
			MaxProcs:    curNproc.Max + 1,
		},
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = sb.Start(context.Background())
	var gotErrno syscall.Errno
	if !errors.Is(err, ErrUndeliverable) || !errors.Is(err, syscall.EPERM) || !errors.As(err, &gotErrno) || gotErrno != syscall.EPERM {
		t.Fatalf("Start = %v (errno=%v, out=%q), want ErrUndeliverable + syscall.EPERM", err, gotErrno, out.String())
	}

	// Also exercise both post-RLIMIT_AS failure paths inside execPayload while
	// RLIMIT_AS = 4096 is ALREADY active in the kernel (SetRaw failing after
	// RLIMIT_AS, and execPrepared failing with ETXTBSY under RLIMIT_AS = 4096).
	status := runInitProtocol(t, initConfig{
		initCommon: initCommon{
			Row: Minimal.String(),
			Cmd: "/bin/true",
			Env: largeEnv,
		},
		LateRlimits: []rlimit.Limit{
			{Resource: unix.RLIMIT_AS, Cur: 4096, Max: 4096},
			{Resource: unix.RLIMIT_NPROC, Cur: curNproc.Max + 1, Max: curNproc.Max + 1},
		},
	}, sysProcAttr(minimalRow(), true))
	if outcome, reason, errno := classifyStatus(status); outcome != initRefused || errno != syscall.EPERM || !strings.Contains(reason, "bound:") {
		t.Fatalf("SetRaw failure after RLIMIT_AS=4096: outcome=%v reason=%q errno=%v (raw=%q)", outcome, reason, errno, status)
	}

	busyBin := filepath.Join(t.TempDir(), "busy-under-rlimit-as")
	trueBytes, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Skipf("reading /bin/true: %v", err)
	}
	if err := os.WriteFile(busyBin, trueBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	wf, err := os.OpenFile(busyBin, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wf.Close()
	status = runInitProtocol(t, initConfig{
		initCommon: initCommon{
			Row: Minimal.String(),
			Cmd: busyBin,
			Env: largeEnv,
		},
		LateRlimits: []rlimit.Limit{
			{Resource: unix.RLIMIT_AS, Cur: 4096, Max: 4096},
		},
	}, sysProcAttr(minimalRow(), true))
	if outcome, reason, errno := classifyStatus(status); outcome != initRefused || errno != syscall.ETXTBSY || !strings.Contains(reason, "exec ") {
		t.Fatalf("execPrepared ETXTBSY under RLIMIT_AS=4096: outcome=%v reason=%q errno=%v (raw=%q)", outcome, reason, errno, status)
	}
}

func TestCgroupMaxProcsOneAcrossMinimalAndDefaultRows(t *testing.T) {
	requireCgroups(t)
	if _, err := os.Stat("/bin/true"); err != nil {
		t.Skip("no /bin/true")
	}
	// Use a ~1.6 MiB environment (within Linux's 2 MiB ARG_MAX) so
	// readInitConfig + prepareExec cross Go's ~4 MiB initial GC heap trigger
	// even in non-race builds before execPayload writes pids.max = 1.
	largeEnv := make([]string, 0, 1650)
	pad := strings.Repeat("z", 960)
	for i := range 1650 {
		largeEnv = append(largeEnv, fmt.Sprintf("SANDBOX_PIDS1_PAD_%04d=%s", i, pad))
	}

	// Default row (Strong or OS) with MaxProcs: 1.
	sb, err := New(Spec{
		Exec:    "/bin/true",
		Env:     largeEnv,
		Network: true,
		Limits:  Limits{MaxProcs: 1},
	})
	if err != nil {
		t.Fatalf("default New: %v", err)
	}
	startOrSkip(t, sb)
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("default Wait(MaxProcs=1): %+v %v", es, err)
	}
	if st, err := sb.Stats(); err != nil || st.Accounting != AccountingCgroups || st.ForksRefused != 0 || st.ProcessKills != 0 {
		t.Fatalf("default Stats(MaxProcs=1): %+v %v, want AccountingCgroups with 0 ForksRefused and 0 ProcessKills", st, err)
	}

	// Forced Minimal row with cgroup delegation active and MaxProcs: 1 (previously
	// triggered startTemplateThread / GC mark worker clone(CLONE_THREAD) EAGAIN after pids.max=1).
	withHost(t, hostFacts{
		namespaces: errors.New("clone: forced minimal"),
		landlock:   errors.New("landlock: forced minimal"),
	})
	minSB, err := New(Spec{
		Exec:    "/bin/true",
		Env:     largeEnv,
		MinTier: Minimal,
		Network: true,
		Limits:  Limits{MaxProcs: 1},
	})
	if err != nil {
		t.Fatalf("minimal New: %v", err)
	}
	if err := minSB.Start(context.Background()); err != nil {
		t.Fatalf("minimal Start(MaxProcs=1): %v", err)
	}
	if es, err := minSB.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("minimal Wait(MaxProcs=1): %+v %v", es, err)
	}
	if minSB.Tier() != Minimal {
		t.Fatalf("minimal Tier = %v, want Minimal", minSB.Tier())
	}
	if st, err := minSB.Stats(); err != nil || st.Accounting != AccountingCgroups || st.ForksRefused != 0 || st.ProcessKills != 0 {
		t.Fatalf("minimal Stats(MaxProcs=1): %+v %v, want AccountingCgroups with 0 ForksRefused and 0 ProcessKills", st, err)
	}
}

const softNofileHelperEnv = "SANDBOX_TEST_SOFT_NOFILE_HELPER"

func TestInheritedSoftNofileRestoredWhenMaxFilesUnset(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	if os.Getenv(softNofileHelperEnv) == "1" {
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:    "/bin/sh",
			Args:    []string{"-c", "ulimit -Sn"},
			MinTier: Minimal,
			Network: true,
			Limits:  Limits{CPUSeconds: 10},
			Stdout:  &out,
			Stderr:  &out,
		})
		if err != nil {
			t.Fatalf("helper New: %v", err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("helper Start: %v", err)
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("helper Wait: %+v %v (out=%q)", es, err, out.String())
		}
		if got := strings.TrimSpace(out.String()); got != "128" {
			t.Fatalf("payload soft RLIMIT_NOFILE = %q, want 128 (inherited pre-Go soft limit)", got)
		}
		return
	}
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(unix.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatalf("getrlimit NOFILE: %v", err)
	}
	if orig.Max < 256 {
		t.Skipf("RLIMIT_NOFILE hard limit %d < 256", orig.Max)
	}
	// Spawn a shell that lowers soft RLIMIT_NOFILE to 128 while keeping hard >= 256,
	// then execs this Go test binary so Go's syscall.init() raises soft to Max-1
	// and stashes 128 in origRlimitNofile.
	cmd := exec.Command("/bin/sh", "-c", `ulimit -Sn 128 && exec "$1" -test.run '^TestInheritedSoftNofileRestoredWhenMaxFilesUnset$'`, "sh", must(os.Executable()))
	cmd.Env = append(os.Environ(), softNofileHelperEnv+"=1")
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sub-helper failed: %v\n%s", err, combined)
	}
}

// kernelAtLeast reports whether the running kernel is at least
// major.minor.
func kernelAtLeast(major, minor int) bool {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return false
	}
	var rel []byte
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		rel = append(rel, byte(c))
	}
	var gotMajor, gotMinor int
	fmt.Sscanf(string(rel), "%d.%d", &gotMajor, &gotMinor)
	return gotMajor > major || (gotMajor == major && gotMinor >= minor)
}

// The placement probe runs on the caller's clock: a context that has
// already ended refuses Start at once and remembers no answer.
func TestPlacementProbeHonorsContext(t *testing.T) {
	requireTree(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A hierarchy spelled differently from the default's is a fresh
	// cache entry over the same live kernel interface.
	fresh := &nslinux.Hierarchy{Root: "/sys/fs/cgroup/", ProcMounts: "/proc/self/mounts", ProcSelfCgroup: "/proc/self/cgroup"}
	if _, err := placementSupported(ctx, fresh); !errors.Is(err, context.Canceled) {
		t.Fatalf("probe under a cancelled context: %v", err)
	}
	// Nothing was cached for that hierarchy: a live context probes.
	if _, err := placementSupported(context.Background(), fresh); errors.Is(err, context.Canceled) {
		t.Fatal("the cancelled probe's outcome was remembered")
	}
}

// Cgroup names differ across calls, and residue named after the pid
// alone or the pid and a counter — a predecessor killed at this pid
// with its probe or run cgroup still standing — never shadows the
// next probe or run: Start still places.
func TestCgroupNamesSurviveResidue(t *testing.T) {
	if cgroupName("x") == cgroupName("x") {
		t.Fatal("two cgroup names collide")
	}
	requireTree(t)
	requireCgroups(t)
	h := nslinux.DefaultHierarchy()
	self, err := h.SelfDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		fmt.Sprintf(".placement-%d", os.Getpid()),
		fmt.Sprintf(".placement-%d-1", os.Getpid()),
		fmt.Sprintf("sandbox-%d-1", os.Getpid()),
	} {
		residue := filepath.Join(filepath.Dir(self), name)
		if err := os.Mkdir(residue, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatalf("cannot seed residue beside %s: %v", self, err)
		}
		t.Cleanup(func() { os.Remove(residue) })
	}
	// A hierarchy spelled afresh probes anew, beside the residue.
	fresh := &nslinux.Hierarchy{Root: "/sys/fs/cgroup", ProcMounts: "/proc/mounts", ProcSelfCgroup: "/proc/self/../self/cgroup"}
	ok, err := placementSupported(context.Background(), fresh)
	if err != nil || !ok {
		t.Fatalf("placement beside residue: %v %v", ok, err)
	}
	b, err := selectBounds(context.Background(), Limits{MemoryBytes: 64 << 20}, fresh)
	if err != nil {
		t.Fatalf("run cgroup beside residue: %v", err)
	}
	defer b.cgroup.Delete()
	if b.accounting != AccountingCgroups {
		t.Fatalf("accounting %v, want cgroups", b.accounting)
	}
}

// withHost pins the probed facts for one test, so every row can be
// exercised on one host.
func withHost(t *testing.T, f hostFacts) {
	t.Helper()
	prev := hostOverride
	hostOverride = &f
	t.Cleanup(func() { hostOverride = prev })
}

// Row selection picks the highest row whose facts hold for the
// spec's network intent and names what fails for the rows passed
// over: the network namespace matters only to a spec denying the
// network, and a host refusing namespaces reaches the OS row where
// Landlock and the seccomp kill hold, Minimal otherwise.
func TestSelectRow(t *testing.T) {
	ns, net, sk, ll := errors.New("namespaces: EPERM"), errors.New("network namespace: EINVAL"), errors.New("seccomp kill-process action: ENOSYS"), errors.New("landlock: ENOSYS")
	cases := []struct {
		facts   hostFacts
		network bool
		want    row
		below   []string
	}{
		{hostFacts{}, false, strongRow(), nil},
		{hostFacts{netns: net}, false, osRow(), []string{net.Error()}},
		{hostFacts{netns: net, landlock: ll}, false, minimalRow(), []string{net.Error(), ll.Error()}},
		{hostFacts{netns: net}, true, strongRow(), nil},
		{hostFacts{namespaces: ns, netns: net}, true, osRow(), []string{ns.Error()}},
		{hostFacts{namespaces: ns, netns: net, landlock: ll}, true, minimalRow(), []string{ns.Error(), ll.Error()}},
		{hostFacts{seccompKill: sk}, true, minimalRow(), []string{sk.Error()}},
		{hostFacts{namespaces: ns, netns: net, seccompKill: sk}, false, minimalRow(), []string{ns.Error(), sk.Error()}},
		{hostFacts{namespaces: ns, netns: net, seccompKill: sk, landlock: ll}, false, minimalRow(), []string{ns.Error(), sk.Error(), ll.Error()}},
	}
	for _, c := range cases {
		got, below := selectRow(c.facts, c.network)
		if got != c.want || strings.Join(below, "|") != strings.Join(c.below, "|") {
			t.Errorf("selectRow(%+v, %v) = %v %q, want %v %q", c.facts, c.network, got, below, c.want, c.below)
		}
	}
}

// MinTier fails closed before exec: a host reaching only the Minimal
// row refuses a stronger demand at Start, cloning nothing, naming
// what the host lacks; Tier stays None. The same host admits the
// demand it can meet.
func TestMinTierRefusesBeforeExec(t *testing.T) {
	withHost(t, hostFacts{namespaces: errors.New("clone: operation not permitted (forced)"), landlock: errors.New("landlock: forced")})
	for _, min := range []Isolation{Strong, OS} {
		sb, err := New(Spec{Exec: "/bin/true", Network: true, Limits: Limits{CPUSeconds: 60}, MinTier: min})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if !errors.Is(err, ErrWeakerThanRequired) {
			t.Fatalf("MinTier %v on a minimal host: %v", min, err)
		}
		var te *TierError
		wrapped := fmt.Errorf("a caller's wrap: %w", err)
		if !errors.As(wrapped, &te) || te.Reached != Minimal || te.Required != min || len(te.Lacking) == 0 || !strings.Contains(te.Lacking[0], "(forced)") {
			t.Fatalf("the refusal as a value: %+v", te)
		}
		if errors.Is(err, ErrUndeliverable) || errors.Is(err, ErrUnsupported) || errors.Unwrap(err) != ErrWeakerThanRequired {
			t.Fatalf("the refusal's class: %v", err)
		}
		for _, want := range []string{"minimal", "(forced)", min.String() + " required"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("refusal %q does not name %q", err, want)
			}
		}
		if sb.(*linuxSandbox).cmd != nil || sb.Tier() != None {
			t.Fatalf("a refused Start ran something: tier %v", sb.Tier())
		}
	}
	sb, err := New(Spec{Exec: "/bin/true", Network: true, Limits: Limits{CPUSeconds: 60}, MinTier: Minimal})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start on the admitted row: %v", err)
	}
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %+v %v", es, err)
	}
	if sb.Tier() != Minimal {
		t.Fatalf("Tier = %v, want minimal", sb.Tier())
	}
}

// Tier is derived from the row that ran: None before Start, the
// Strong row's tier once it applied.
func TestTierDerived(t *testing.T) {
	requireTree(t)
	sb, err := New(Spec{Exec: "/world", Root: worldTree})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if sb.Tier() != None {
		t.Fatalf("Tier before Start = %v", sb.Tier())
	}
	startOrSkip(t, sb)
	if sb.Tier() != Strong {
		t.Fatalf("Tier after Start = %v", sb.Tier())
	}
	if _, err := sb.Wait(); err != nil {
		t.Fatal(err)
	}
}

// The Minimal row: the caller's own namespaces and world — no pid 1,
// the host's hostname and root, the host's environment — no
// hardening, and the bounds with their accounting reported.
func TestMinimalRow(t *testing.T) {
	requireTree(t)
	withHost(t, hostFacts{namespaces: errors.New("forced"), landlock: errors.New("landlock: forced")})
	var out bytes.Buffer
	sb, err := New(Spec{Exec: filepath.Join(worldTree, "world"), Network: true, Limits: Limits{CPUSeconds: 60}, Stdout: &out, Stderr: os.Stderr})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if sb.Tier() != Minimal {
		t.Fatalf("Tier = %v, want minimal", sb.Tier())
	}
	es, err := sb.Wait()
	if err != nil || es.Code != 0 {
		t.Fatalf("Wait: %+v %v\n%s", es, err, out.String())
	}
	f := facts(out.String())
	cwd, _ := os.Getwd()
	cwd, _ = filepath.EvalSymlinks(cwd)
	host, _ := os.ReadFile("/proc/sys/kernel/hostname")
	entries, _ := os.ReadDir("/")
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for k, want := range map[string]string{
		"cwd":           cwd,
		"root":          strings.Join(names, ","),
		"nnp":           "0 err=false",
		"proc-hostname": fmt.Sprintf("%q", strings.TrimSpace(string(host))),
	} {
		if f[k] != want {
			t.Errorf("%s = %q, want %q", k, f[k], want)
		}
	}
	if f["pid"] == "1" || f["pid"] == "" {
		t.Errorf("pid = %q: the minimal row has no pid namespace", f["pid"])
	}
	if f["env"] == "0" || f["env"] == "" {
		t.Errorf("env = %q: without a Root the host environment is inherited", f["env"])
	}
	if b, ok := f["bounding"]; !ok || b == "0" {
		t.Errorf("bounding = %q: the minimal row hardens nothing", b)
	}
	st, err := sb.Stats()
	if err != nil || st.Accounting != AccountingRlimits {
		t.Fatalf("Stats = %+v, %v", st, err)
	}
}

// The Minimal row refuses what only a security boundary delivers — a
// Root, a hostname, a denied network, a read-only grant — and a spec
// with no limits, which would leave it nothing to apply; each before
// anything runs. The same intents run on the Strong row.
func TestMinimalRefusesUndeliverable(t *testing.T) {
	requireTree(t)
	withHost(t, hostFacts{namespaces: errors.New("forced"), landlock: errors.New("landlock: forced")})
	tree := worldFixture(t, "grant-ro")
	world := filepath.Join(tree, "world")
	limits := Limits{CPUSeconds: 60}
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"root", Spec{Exec: "/world", Root: tree, Network: true, Limits: limits}, "cannot restrict the world"},
		{"hostname", Spec{Exec: world, Network: true, Hostname: "h", Limits: limits}, "no hostname"},
		{"network denied", Spec{Exec: world, Limits: limits}, "cannot deny the network"},
		{"read-only grant", Spec{Exec: world, Network: true, Limits: limits, PathGrants: []PathGrant{{Path: filepath.Join(tree, "grant-ro"), Access: ReadOnly}}}, "read-only"},
		{"no limits", Spec{Exec: world, Network: true}, "none were stated"},
	}
	for _, c := range cases {
		sb, err := New(c.spec)
		if err != nil {
			t.Fatalf("%s: New: %v", c.name, err)
		}
		err = sb.Start(context.Background())
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want ErrUndeliverable naming %q", c.name, err, c.want)
		}
		if sb.(*linuxSandbox).cmd != nil {
			t.Errorf("%s: something was cloned", c.name)
		}
	}
	withHost(t, hostFacts{})
	requireUserns(t)
	for _, c := range cases[:2] {
		sb, err := New(c.spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("the strong row delivers %s: %v", c.name, err)
		}
		sb.Wait()
	}
}

// Cancellation on the Minimal row kills the run's process group, so a
// child the payload spawned dies with it.
func TestMinimalCancelKillsGroup(t *testing.T) {
	withHost(t, hostFacts{namespaces: errors.New("forced"), landlock: errors.New("landlock: forced")})
	cancelKillsGroup(t, Minimal)
}

// The OS row's kill tie is the process group's too, having no pid
// namespace.
func TestOSRowCancelKillsGroup(t *testing.T) {
	osHost(t)
	cancelKillsGroup(t, OS)
}

func cancelKillsGroup(t *testing.T, tier Isolation) {
	t.Helper()
	requireTree(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sb, err := New(Spec{Exec: filepath.Join(worldTree, "world"), Args: []string{"spawn"}, Network: true, Limits: Limits{CPUSeconds: 600}, Stdout: w, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Start(ctx); err != nil {
		w.Close()
		t.Fatalf("Start: %v", err)
	}
	w.Close()
	if sb.Tier() != tier {
		t.Fatalf("Tier = %v, want %v", sb.Tier(), tier)
	}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "child=") {
		t.Fatalf("payload announced %q, %v", line, err)
	}
	var child int
	fmt.Sscanf(line, "child=%d", &child)
	cancel()
	es, err := sb.Wait()
	if err != nil || !es.Signaled {
		t.Fatalf("Wait after cancel: %+v %v", es, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child))
		if errors.Is(err, os.ErrNotExist) || (err == nil && strings.Contains(string(st), ") Z ")) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the spawned child %d outlived the cancelled run: %q", child, st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The group kill never addresses a group by a reaped leader's pid: a
// leader os.Process knows was waited for is reported gone, and a live
// leader's group is killed whole.
func TestKillRunGuardsReapedLeader(t *testing.T) {
	if _, err := os.Stat("/bin/sleep"); err != nil {
		t.Skip("no /bin/sleep on this host")
	}
	reaped := exec.Command("/bin/sleep", "60")
	reaped.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := reaped.Start(); err != nil {
		t.Fatal(err)
	}
	reaped.Process.Kill()
	reaped.Wait()
	if err := killRun(minimalRow(), bounds{}, reaped.Process); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("a reaped leader: %v, want ErrProcessDone", err)
	}
	// A cgroup kill that failed is the error, even beside a process
	// that is gone: exec ignores a Cancel that says ErrProcessDone.
	err := killRun(minimalRow(), bounds{cgroup: &nslinux.Cgroup{Dir: "/nonexistent-cgroup-for-this-test"}}, reaped.Process)
	if err == nil || errors.Is(err, os.ErrProcessDone) || !strings.Contains(err.Error(), "nonexistent-cgroup") {
		t.Fatalf("a failed cgroup kill beside a reaped leader: %v", err)
	}
	live := exec.Command("/bin/sleep", "60")
	live.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	if err := killRun(minimalRow(), bounds{}, live.Process); err != nil {
		t.Fatalf("a live leader: %v", err)
	}
	if err := live.Wait(); err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("the group kill did not reach the leader: %v", err)
	}
}

// Start's report of an init that did not reach exec follows the
// status shape: a refused intent is ErrUndeliverable; a row failing
// to apply is reported as that under neither sentinel; a death
// before composing names the contract, or the caller's context.
func TestStartFailureClasses(t *testing.T) {
	ctxErr := context.DeadlineExceeded
	cases := []struct {
		outcome initOutcome
		reason  string
		errno   syscall.Errno
		ctxErr  error
		is      []error
		isNot   []error
		text    string
	}{
		{initRefused, "chdir /x: no such file", 0, nil, []error{ErrUndeliverable}, []error{ErrWeakerThanRequired, fs.ErrNotExist}, "chdir /x"},
		{initRefused, "exec /x: no such file", syscall.ENOENT, nil, []error{ErrUndeliverable, fs.ErrNotExist}, []error{ErrWeakerThanRequired, fs.ErrPermission}, "exec /x: no such file"},
		{initRefused, "exec /x: permission denied", syscall.EACCES, nil, []error{ErrUndeliverable, fs.ErrPermission}, []error{ErrWeakerThanRequired, fs.ErrNotExist}, "exec /x: permission denied"},
		{initRefused, "exec /x: text file busy", syscall.ETXTBSY, nil, []error{ErrUndeliverable}, []error{ErrWeakerThanRequired, syscall.ENOENT}, "exec /x: text file busy"},
		{initApplyFailed, "pivot /x: invalid", 0, nil, nil, []error{ErrUndeliverable, ErrWeakerThanRequired, fs.ErrNotExist}, "the strong row failed to apply on this host: pivot /x"},
		{initApplyFailed, "bind /a -> /b: no such file", syscall.ENOENT, nil, []error{syscall.ENOENT, fs.ErrNotExist}, []error{ErrUndeliverable, ErrWeakerThanRequired}, "the strong row failed to apply on this host: bind /a -> /b"},
		{initDied, "", 0, ctxErr, []error{ctxErr}, []error{ErrUndeliverable}, "ended before exec"},
		{initDied, "", 0, nil, nil, []error{ErrUndeliverable}, "must not act under " + envInit},
		{initGarbled, "", 0, nil, nil, []error{ErrUndeliverable}, "unreadable init status"},
	}
	for _, c := range cases {
		err := startFailure(strongRow().tier, c.outcome, c.reason, c.errno, []byte("junk"), c.ctxErr, errors.New("exit status 127"))
		for _, wantIs := range c.is {
			if !errors.Is(err, wantIs) {
				t.Errorf("%v (%q): %v is not %v", c.outcome, c.reason, err, wantIs)
			}
		}
		if c.errno != 0 {
			var gotErrno syscall.Errno
			if !errors.Is(err, c.errno) || !errors.As(err, &gotErrno) || gotErrno != c.errno || errors.Unwrap(err) != c.errno {
				t.Errorf("%v (%q): %v did not preserve errno %v via Is/As/Unwrap (got %v, unwrap=%v)", c.outcome, c.reason, err, c.errno, gotErrno, errors.Unwrap(err))
			}
		} else {
			if errors.Is(err, syscall.Errno(0)) {
				t.Errorf("%v (%q): zero-errno error matched syscall.Errno(0)", c.outcome, c.reason)
			}
			gotErrno := syscall.EINVAL
			if errors.As(err, &gotErrno) || gotErrno != syscall.EINVAL {
				t.Errorf("%v (%q): zero-errno error matched errors.As (got %v)", c.outcome, c.reason, gotErrno)
			}
			if (c.outcome == initRefused || c.outcome == initApplyFailed) && errors.Unwrap(err) != nil {
				t.Errorf("%v (%q): zero-errno error Unwrap() = %v, want nil", c.outcome, c.reason, errors.Unwrap(err))
			}
		}
		for _, not := range c.isNot {
			if errors.Is(err, not) {
				t.Errorf("%v (%q): %v is %v", c.outcome, c.reason, err, not)
			}
		}
		if !strings.Contains(err.Error(), c.text) {
			t.Errorf("%v (%q): %q lacks %q", c.outcome, c.reason, err, c.text)
		}
	}

	var nilUndeliv *undeliverableError
	if nilUndeliv.Error() != "" || nilUndeliv.Unwrap() != nil || nilUndeliv.Is(ErrUndeliverable) {
		t.Fatalf("nil *undeliverableError methods must be zero-safe")
	}
	timedOutUndeliv := newUndeliverableError("timed out", syscall.ETIMEDOUT)
	var timeoutTarget interface{ Timeout() bool }
	if !errors.As(timedOutUndeliv, &timeoutTarget) || !timeoutTarget.Timeout() {
		t.Fatalf("undeliverableError with ETIMEDOUT did not satisfy Timeout() interface via errors.As")
	}
	var nilApply *applyFailedError
	if nilApply.Error() != "" || nilApply.Unwrap() != nil {
		t.Fatalf("nil *applyFailedError methods must be zero-safe")
	}

	wrappedCause := undeliverableCause(&os.PathError{Op: "open", Path: "/x", Err: syscall.ENOENT}, "exec /x: %s", "missing")
	var causeErrno syscall.Errno
	if !errors.Is(wrappedCause, ErrUndeliverable) || !errors.Is(wrappedCause, fs.ErrNotExist) || !errors.As(wrappedCause, &causeErrno) || causeErrno != syscall.ENOENT {
		t.Fatalf("undeliverableCause(PathError) = %v (errno=%v), want ErrUndeliverable + fs.ErrNotExist + ENOENT", wrappedCause, causeErrno)
	}
	for _, noErrno := range []error{undeliverableCause(errors.New("plain"), "plain"), undeliverableCause(nil, "nil")} {
		got := syscall.EINVAL
		if !errors.Is(noErrno, ErrUndeliverable) || errors.Is(noErrno, syscall.Errno(0)) || errors.As(noErrno, &got) || got != syscall.EINVAL {
			t.Fatalf("undeliverableCause without errno = %v (got=%v)", noErrno, got)
		}
	}
}

func TestStartRefusalPreservesErrnoAcrossRows(t *testing.T) {
	requireTree(t)
	worldBin := filepath.Join(worldTree, "world")
	missingHostExec := filepath.Join(t.TempDir(), "missing-exec")
	missingHostWD := filepath.Join(t.TempDir(), "missing-workdir")

	assertNotExist := func(t *testing.T, label string, spec Spec) {
		t.Helper()
		sb, err := New(spec)
		if err != nil {
			t.Fatalf("%s: New: %v", label, err)
		}
		err = sb.Start(t.Context())
		if err == nil {
			_ = sb.Destroy()
			t.Fatalf("%s: Start succeeded, want ErrUndeliverable + ENOENT", label)
		}
		var gotErrno syscall.Errno
		if !errors.Is(err, ErrUndeliverable) || !errors.Is(err, syscall.ENOENT) || !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &gotErrno) || gotErrno != syscall.ENOENT {
			t.Fatalf("%s: Start = %v (errno=%v), want ErrUndeliverable + syscall.ENOENT + fs.ErrNotExist", label, err, gotErrno)
		}
	}

	t.Run("strong", func(t *testing.T) {
		requireUserns(t)
		withHost(t, hostFacts{})
		tree := worldFixture(t)
		assertNotExist(t, "root/missing-exec", Spec{Root: tree, Exec: "/missing-exec"})
		assertNotExist(t, "root/missing-workdir", Spec{Root: tree, Exec: "/world", WorkDir: "/missing-workdir"})
		assertNotExist(t, "host/missing-exec", Spec{Exec: missingHostExec})
		assertNotExist(t, "host/missing-workdir", Spec{Exec: worldBin, WorkDir: missingHostWD})
	})

	t.Run("os", func(t *testing.T) {
		osHost(t)
		tree := worldFixture(t)
		assertNotExist(t, "root/missing-exec", Spec{Root: tree, Exec: "/missing-exec"})
		assertNotExist(t, "root/missing-workdir", Spec{Root: tree, Exec: "/world", WorkDir: "/missing-workdir"})
		assertNotExist(t, "host/missing-exec", Spec{Exec: missingHostExec})
		assertNotExist(t, "host/missing-workdir", Spec{Exec: worldBin, WorkDir: missingHostWD})

		scriptPath := filepath.Join(tree, "script")
		if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		sbScript, err := New(Spec{Root: tree, Exec: "/script"})
		if err != nil {
			t.Fatalf("New(script): %v", err)
		}
		scriptErr := sbScript.Start(t.Context())
		gotErrno := syscall.EINVAL
		if !errors.Is(scriptErr, ErrUndeliverable) || errors.Is(scriptErr, syscall.Errno(0)) || errors.As(scriptErr, &gotErrno) || gotErrno != syscall.EINVAL {
			t.Fatalf("Start(script under OS Root) = %v (errno=%v), want ErrUndeliverable without errno", scriptErr, gotErrno)
		}

		if os.Geteuid() != 0 {
			execOnly := filepath.Join(tree, "exec-only")
			data, err := os.ReadFile(filepath.Join(tree, "world"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(execOnly, data, 0o111); err != nil {
				t.Fatal(err)
			}
			sbExecOnly, err := New(Spec{Root: tree, Exec: "/exec-only"})
			if err != nil {
				t.Fatalf("New(exec-only): %v", err)
			}
			permErr := sbExecOnly.Start(t.Context())
			var permErrno syscall.Errno
			if !errors.Is(permErr, ErrUndeliverable) || !errors.Is(permErr, syscall.EACCES) || !errors.Is(permErr, fs.ErrPermission) || !errors.As(permErr, &permErrno) || permErrno != syscall.EACCES {
				t.Fatalf("Start(exec-only under OS Root) = %v (errno=%v), want ErrUndeliverable + syscall.EACCES + fs.ErrPermission", permErr, permErrno)
			}
		}
	})

	t.Run("minimal", func(t *testing.T) {
		withHost(t, hostFacts{namespaces: errors.New("forced"), landlock: errors.New("landlock: forced")})
		limits := Limits{CPUSeconds: 60}
		assertNotExist(t, "host/missing-exec", Spec{Exec: missingHostExec, Network: true, Limits: limits})
		assertNotExist(t, "host/missing-workdir", Spec{Exec: worldBin, WorkDir: missingHostWD, Network: true, Limits: limits})

		sb, err := New(Spec{Exec: "relative-exec", Network: true, Limits: limits})
		if err != nil {
			t.Fatalf("New(relative): %v", err)
		}
		err = sb.Start(t.Context())
		gotErrno := syscall.EINVAL
		if !errors.Is(err, ErrUndeliverable) || errors.Is(err, syscall.Errno(0)) || errors.As(err, &gotErrno) || gotErrno != syscall.EINVAL {
			t.Fatalf("Start(relative) = %v (errno=%v), want ErrUndeliverable without errno", err, gotErrno)
		}
	})
}

// runInitProtocol drives the re-exec protocol as Start does, with a
// config of the test's choosing, and returns the status the init
// wrote.
func runInitProtocol(t *testing.T, cfg initConfig, attr *syscall.SysProcAttr) []byte {
	t.Helper()
	cmd := exec.Command("/proc/self/exe")
	cmd.SysProcAttr = attr
	_, _, _, status, err := launchInit(cmd, &cfg, nil, func() { cmd.Process.Kill() })
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	cmd.Wait() // the payloads these configs name end on their own
	return status
}

// The init tells a mechanism that failed to apply — a pivot onto a
// root that is no directory, which the parent never hands it — apart
// from an intent it could not deliver — a bind whose source is gone,
// a working directory it cannot enter — by the status shape it
// writes; and it refuses a row it does not know rather than running
// an unhardened one under that name.
func TestInitReportsApplicationFailure(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	tree, err := filepath.EvalSymlinks(worldFixture(t, "grant-ro"))
	if err != nil {
		t.Fatal(err)
	}
	attr := sysProcAttr(strongRow(), false)
	for _, errno := range []syscall.Errno{syscall.ENOENT, syscall.ENOTDIR, syscall.ELOOP, syscall.EISDIR} {
		if !isBindRaceErr(fmt.Errorf("wrapped: %w", errno)) {
			t.Fatalf("isBindRaceErr(%v) = false, want true", errno)
		}
	}
	if isBindRaceErr(fmt.Errorf("wrapped: %w", syscall.EPERM)) || isBindRaceErr(nil) {
		t.Fatal("isBindRaceErr matched non-race error")
	}

	status := runInitProtocol(t, initConfig{initCommon: initCommon{Row: Strong.String(), Cmd: "/world", Env: []string{}}, Root: filepath.Join(tree, "etc", "tree-marker")}, attr)
	if outcome, reason, _ := classifyStatus(status); outcome != initApplyFailed || (!strings.Contains(reason, "pivot") && !strings.Contains(reason, "substrate")) {
		t.Fatalf("a root that is a file reported as %v %q (status %q)", outcome, reason, status)
	}
	status = runInitProtocol(t, initConfig{
		initCommon: initCommon{Row: Strong.String(), Cmd: "/world", Env: []string{}},
		Root:       tree,
		StageRoot:  true,
		Binds:      []bind{{Source: "/nonexistent-source-for-this-test", Target: filepath.Join(tree, "grant-ro")}},
	}, attr)
	if outcome, reason, errno := classifyStatus(status); outcome != initRefused || !strings.Contains(reason, "bind") || errno != syscall.ENOENT {
		t.Fatalf("a vanished bind source reported as %v %q errno=%v (status %q)", outcome, reason, errno, status)
	}

	// A bind target inside Root or a bind source swapped to a symlink after
	// parent resolution is refused with ELOOP as an undeliverable intent
	// without mounting onto the symlink target.
	hostCanary := must(canonical(t.TempDir()))
	grantSrc := must(canonical(t.TempDir()))
	swappedTarget := filepath.Join(tree, "swapped-link-target")
	if err := os.Symlink(hostCanary, swappedTarget); err != nil {
		t.Fatal(err)
	}
	status = runInitProtocol(t, initConfig{
		initCommon: initCommon{Row: Strong.String(), Cmd: "/world", Env: []string{}},
		Root:       tree,
		StageRoot:  true,
		Binds:      []bind{{Source: grantSrc, Host: grantSrc, Target: swappedTarget}},
	}, attr)
	if outcome, reason, errno := classifyStatus(status); outcome != initRefused || !strings.Contains(reason, "bind") || errno != syscall.ELOOP {
		t.Fatalf("a symlink-swapped bind target reported as %v %q errno=%v (status %q)", outcome, reason, errno, status)
	}
	swappedSource := filepath.Join(must(canonical(t.TempDir())), "swapped-link-source")
	if err := os.Symlink(hostCanary, swappedSource); err != nil {
		t.Fatal(err)
	}
	status = runInitProtocol(t, initConfig{
		initCommon: initCommon{Row: Strong.String(), Cmd: "/world", Env: []string{}},
		Root:       tree,
		StageRoot:  true,
		Binds:      []bind{{Source: swappedSource, Host: swappedSource, Target: filepath.Join(tree, "grant-ro")}},
	}, attr)
	if outcome, reason, errno := classifyStatus(status); outcome != initRefused || !strings.Contains(reason, "bind") || errno != syscall.ELOOP {
		t.Fatalf("a symlink-swapped bind source reported as %v %q errno=%v (status %q)", outcome, reason, errno, status)
	}
	status = runInitProtocol(t, initConfig{initCommon: initCommon{Row: Strong.String(), WorkDir: "/nonexistent-dir", Cmd: "/world", Env: []string{}}, Root: tree, StageRoot: true}, attr)
	if outcome, reason, errno := classifyStatus(status); outcome != initRefused || !strings.Contains(reason, "chdir") || errno != syscall.ENOENT {
		t.Fatalf("an unenterable workdir reported as %v %q errno=%v (status %q)", outcome, reason, errno, status)
	}
	status = runInitProtocol(t, initConfig{initCommon: initCommon{Row: "bogus", Cmd: filepath.Join(tree, "world"), Env: []string{}}}, sysProcAttr(minimalRow(), true))
	if outcome, reason, _ := classifyStatus(status); outcome != initApplyFailed || !strings.Contains(reason, "unknown row") {
		t.Fatalf("an unknown row reported as %v %q (status %q)", outcome, reason, status)
	}

	// End-to-end Start refusal on an executable held open for writing preserves
	// both ErrUndeliverable and syscall.ETXTBSY across the re-exec status pipe.
	busyBin := filepath.Join(t.TempDir(), "busy-bin")
	worldBytes, err := os.ReadFile(filepath.Join(tree, "world"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(busyBin, worldBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	wf, err := os.OpenFile(busyBin, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wf.Close()
	sb, err := New(Spec{Exec: busyBin, Limits: Limits{CPUSeconds: 5}})
	if err != nil {
		t.Fatal(err)
	}
	startErr := sb.Start(t.Context())
	var gotErrno syscall.Errno
	if !errors.Is(startErr, ErrUndeliverable) || !errors.Is(startErr, syscall.ETXTBSY) || !errors.As(startErr, &gotErrno) || gotErrno != syscall.ETXTBSY {
		t.Fatalf("Start(ETXTBSY) = %v (errno=%v), want ErrUndeliverable + syscall.ETXTBSY", startErr, gotErrno)
	}
}

// TestDestroyDuringWait pins Destroy against a Wait in progress on
// every row: the run is killed and both callers see its end.
func TestDestroyDuringWait(t *testing.T) {
	requireTree(t)
	sb, err := New(Spec{Exec: "/world", Args: []string{"sleep"}, Root: worldTree})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)
	type reaped struct {
		st  ExitStatus
		err error
	}
	waited := make(chan reaped, 1)
	go func() {
		st, err := sb.Wait()
		waited <- reaped{st, err}
	}()
	time.Sleep(200 * time.Millisecond)
	if err := sb.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	select {
	case r := <-waited:
		if r.err != nil || !r.st.Signaled {
			t.Fatalf("Wait = %+v %v, want the kill", r.st, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Wait outlived Destroy")
	}
}

// TestCPUBoundKillAttributed pins the CPU bound's kill on Linux as
// attributable: RLIMIT_CPU ends a busy payload with a kill, and the
// account names the CPU bound by the dead process's own CPU time at
// it, where a payload ended by anything else leaves it unnamed.
func TestCPUBoundKillAttributed(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	sb, err := New(Spec{Exec: "/bin/sh", Args: []string{"-c", "while :; do :; done"}, Network: true, Limits: Limits{CPUSeconds: 1}})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)
	es, err := sb.Wait()
	if err != nil || !es.Signaled || es.Signal != syscall.SIGKILL {
		t.Fatalf("Wait: %+v %v, want the kernel's kill at the bound", es, err)
	}
	if st, err := sb.Stats(); err != nil || st.CPUKills != 1 {
		ps := sb.(*linuxSandbox).cmd.ProcessState
		t.Fatalf("stats %+v %v (user %v, system %v), want the kill attributed to the CPU bound", st, err, ps.UserTime(), ps.SystemTime())
	}
	sb, err = New(Spec{Exec: "/bin/sh", Args: []string{"-c", "sleep 30"}, Network: true, Limits: Limits{CPUSeconds: 1}})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)
	if err := sb.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if es, err := sb.Wait(); err != nil || !es.Signaled || es.Signal != syscall.SIGKILL {
		t.Fatalf("Wait: %+v %v, want the kill by another hand", es, err)
	}
	if st, err := sb.Stats(); err != nil || st.CPUKills != 0 {
		t.Fatalf("stats %+v %v, want a kill by another hand unattributed", st, err)
	}
	// The payload's children's time is theirs, never the payload's: a
	// shell whose two children each spent the bound (dying at the
	// inherited limit), killed by hand once it says so, is not the
	// CPU bound's kill.
	out := &output{} // read while the run's copier still writes it
	sb, err = New(Spec{Exec: "/bin/sh", Args: []string{"-c", "for i in 1 2; do sh -c 'while :; do :; done'; done; echo children=spent; sleep 30"}, Network: true, Limits: Limits{CPUSeconds: 1}, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(out.String(), "children=spent") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "children=spent") {
		t.Fatalf("the children never spent the bound: %q", out.String())
	}
	if err := sb.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if es, err := sb.Wait(); err != nil || !es.Signaled || es.Signal != syscall.SIGKILL {
		t.Fatalf("Wait: %+v %v, want the kill by another hand", es, err)
	}
	if st, err := sb.Stats(); err != nil || st.CPUKills != 0 {
		t.Fatalf("stats %+v %v, want the children's time not the payload's", st, err)
	}
}

// TestZombieCPUClock pins the reading of a dead process's CPU time
// from its process CPU clock before the reap, on the path a run
// takes: a child under a CPU rlimit, whose group timer is then
// running as a run's is, spins until its clock shows a tenth of a
// second, is killed, and shows at least that much as a zombie — a
// loaded host delays the kill, never the reading.
func TestZombieCPUClock(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	cmd := exec.Command("/bin/sh", "-c", "while :; do :; done")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Whatever ends the test, the spinner ends with it: a kill and a
	// reap, each harmless once done.
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	pid := cmd.Process.Pid
	if err := unix.Prlimit(pid, unix.RLIMIT_CPU, &unix.Rlimit{Cur: 100, Max: 100}, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		var ts unix.Timespec
		if err := unix.ClockGettime(processCPUClock(pid), &ts); err != nil {
			t.Fatal(err)
		}
		if time.Duration(ts.Nano()) >= 100*time.Millisecond {
			break
		}
		if time.Now().After(deadline) {
			t.Skip("the host could not spare a tenth of a second of CPU in twenty")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	own, err := zombieCPUTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	var exitErr *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exitErr) {
		t.Fatalf("cmd.Wait() = %v, want *exec.ExitError after kill", err)
	}
	if own < 100*time.Millisecond || own > 30*time.Second {
		t.Fatalf("the zombie's clock read %v for a spinner killed past a tenth of a second", own)
	}
	// A reaped process keeps no clock to read.
	if _, err := zombieCPUTime(pid); !errors.Is(err, unix.ECHILD) {
		t.Fatalf("zombieCPUTime on reaped process = %v, want ECHILD", err)
	}
}

// TestProcessCPUClockID pins the clock id's encoding: the profiling
// clock (the low three bits zero), of the process (the per-thread
// bit clear), the pid recoverable from the complement, the largest
// pid included.
func TestProcessCPUClockID(t *testing.T) {
	for _, pid := range []int{1, 2, 4096, 65535, 4194304} {
		id := processCPUClock(pid)
		if id&7 != 0 || int(^(id>>3)) != pid {
			t.Errorf("processCPUClock(%d) = %d: clock bits %d, pid %d", pid, id, id&7, ^(id >> 3))
		}
	}
}

// A nil Env without a Root inherits the host's environment minus this
// package's own markers.
func TestHostEnvStripsMarkers(t *testing.T) {
	t.Setenv("_SANDBOX_PROBE_MARKER_TEST", "1")
	t.Setenv("SANDBOX_TEST_KEEP", "1")
	env := hostEnv()
	for _, kv := range env {
		if strings.HasPrefix(kv, "_SANDBOX_") {
			t.Fatalf("marker leaked: %s", kv)
		}
	}
	if !slices.Contains(env, "SANDBOX_TEST_KEEP=1") {
		t.Fatal("the host environment was not inherited")
	}
}

// The memory bound closes swap to the run: the cgroup's
// memory.swap.max reads 0 while it runs; where the kernel keeps no
// such knob yet can hold swap, the run is accounted by rlimits
// instead, never by a cgroup that bounds memory alone.
func TestMemoryBoundClosesSwap(t *testing.T) {
	requireTree(t)
	requireCgroups(t)
	sb, err := New(Spec{Exec: "/world", Args: []string{"sleep"}, Root: worldTree, Limits: Limits{MemoryBytes: 64 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	startOrSkip(t, sb)
	defer sb.Destroy()
	st, err := sb.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if st.Accounting == AccountingRlimits {
		// Only a kernel accounting no swap while able to hold some
		// turns a placeable run onto rlimits.
		probe, err := nslinux.DefaultHierarchy().Create(cgroupName("swapprobe"), []string{"memory"})
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Delete()
		if _, err := os.Stat(filepath.Join(probe.Dir, "memory.swap.max")); !errors.Is(err, os.ErrNotExist) || !nslinux.DefaultHierarchy().SwapPossible() {
			t.Fatalf("accounted by rlimits with a swap knob (%v) or no swap support", err)
		}
		return
	}
	dir := sb.(*linuxSandbox).bounds.cgroup.Dir
	swap, err := os.ReadFile(filepath.Join(dir, "memory.swap.max"))
	if err != nil || strings.TrimSpace(string(swap)) != "0" {
		t.Fatalf("memory.swap.max = %q, %v; want 0", swap, err)
	}
	max, _ := os.ReadFile(filepath.Join(dir, "memory.max"))
	if strings.TrimSpace(string(max)) != "67108864" {
		t.Fatalf("memory.max = %q", max)
	}
}

// A memory limit the kernel cannot extend over swap keeps the cgroup
// where the kernel can hold no swap and falls to rlimits where it
// can; any other failure of the limit is a failure.
func TestSwapUnbounded(t *testing.T) {
	possible := func() bool { return true }
	impossible := func() bool { return false }
	unaccounted := fmt.Errorf("%w: enoent", nslinux.ErrSwapUnaccounted)
	cases := []struct {
		name string
		err  error
		swap func() bool
		want bool
		fail string
	}{
		{"bounded", nil, possible, false, ""},
		{"no knob, swap possible", unaccounted, possible, true, ""},
		{"no knob, no swap support", unaccounted, impossible, false, ""},
		{"other failure", errors.New("EACCES"), impossible, false, "EACCES"},
	}
	for _, c := range cases {
		got, err := swapUnbounded(c.err, c.swap)
		if c.fail != "" {
			if err == nil || !strings.Contains(err.Error(), c.fail) {
				t.Errorf("%s: %v %v", c.name, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %v %v, want %v", c.name, got, err, c.want)
		}
	}
}

// Where the kernel accounts no swap, a placeable run keeps its cgroup
// on a kernel without swap support and falls to rlimits — the cgroup
// released — on one that can hold swap.
func TestSelectBoundsWithoutSwapAccounting(t *testing.T) {
	requireCgroups(t)
	prev := setMemoryMax
	setMemoryMax = func(c *nslinux.Cgroup, bytes uint64) error {
		if err := prev(c, bytes); err != nil {
			return err
		}
		return fmt.Errorf("%w: forced", nslinux.ErrSwapUnaccounted)
	}
	t.Cleanup(func() { setMemoryMax = prev })
	swaps := func(present bool) *nslinux.Hierarchy {
		p := filepath.Join(t.TempDir(), "swaps")
		if present {
			if err := os.WriteFile(p, []byte("Filename\tType\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		h := nslinux.DefaultHierarchy()
		h.ProcSwaps = p
		return h
	}
	b, err := selectBounds(context.Background(), Limits{MemoryBytes: 64 << 20}, swaps(true))
	if err != nil || b.accounting != AccountingRlimits || b.cgroup != nil {
		t.Fatalf("swap possible: %+v %v, want rlimits and no cgroup", b, err)
	}
	if leaked := runCgroups(t); len(leaked) > 0 {
		t.Fatalf("the cgroup outlived the fallback: %v", leaked)
	}
	b, err = selectBounds(context.Background(), Limits{MemoryBytes: 64 << 20}, swaps(false))
	if err != nil || b.accounting != AccountingCgroups || b.cgroup == nil {
		t.Fatalf("no swap support: %+v %v, want cgroups", b, err)
	}
	b.cgroup.Delete()
	// A cgroup the fallback cannot release — a member holds it — is
	// reported, never left behind in silence.
	var held *exec.Cmd
	setMemoryMax = func(c *nslinux.Cgroup, bytes uint64) error {
		held = exec.Command("/bin/sleep", "60")
		held.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := held.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.Dir, "cgroup.procs"), []byte(strconv.Itoa(held.Process.Pid)), 0o644); err != nil {
			t.Fatal(err)
		}
		return fmt.Errorf("%w: forced", nslinux.ErrSwapUnaccounted)
	}
	_, err = selectBounds(context.Background(), Limits{MemoryBytes: 64 << 20}, swaps(true))
	held.Process.Kill()
	held.Wait()
	for _, dir := range runCgroups(t) {
		os.Remove(dir)
	}
	if err == nil || !strings.Contains(err.Error(), "releasing the cgroup left unused") {
		t.Fatalf("a held cgroup on the fallback: %v", err)
	}
}

// A MinTier naming no tier is refused at construction, before any
// probe: the tiers are None through Strong.
func TestNewRefusesUnknownMinTier(t *testing.T) {
	for _, min := range []Isolation{Isolation(-1), Strong + 1, Isolation(42)} {
		if _, err := New(Spec{Exec: "/bin/true", Network: true, Limits: Limits{CPUSeconds: 60}, MinTier: min}); err == nil || !strings.Contains(err.Error(), "names no tier") {
			t.Errorf("MinTier %d: %v", min, err)
		}
	}
}

// osHost pins the facts of a host that refuses namespaces and has
// this kernel's Landlock, so the OS row is exercised here; the arm
// skips where the kernel has no Landlock, unless
// SANDBOX_TEST_REQUIRE_LANDLOCK demands it.
func osHost(t *testing.T) {
	t.Helper()
	abi, err := nslinux.LandlockABI()
	unavailable := ""
	if err != nil {
		unavailable = "Landlock is unavailable here: " + err.Error()
	}
	testdemand.Live(t, "SANDBOX_TEST_REQUIRE_LANDLOCK", unavailable)
	withHost(t, hostFacts{namespaces: errors.New("forced"), landlockABI: abi})
}

// The OS row's world under a Root: the tree, the grants and the
// rendezvous directory at their host paths, the tree readable and
// never written, the read-only grant readable and not writable, the
// read-write grant and the rendezvous directory writable, the five
// basic /dev pseudo-devices readable and writable, and nothing else —
// the host's /proc and other devices such as /dev/kmsg are denied;
// the working directory is the tree's; the environment is empty when
// unstated; the network is denied at the socket for every family but
// the local one; no_new_privs is set and the Strong row's filter
// denials hold; the tier is OS.
func TestOSRowWorld(t *testing.T) {
	osHost(t)
	roHost := t.TempDir()
	rwHost := t.TempDir()
	runHost := t.TempDir()
	if err := os.WriteFile(filepath.Join(roHost, "marker"), []byte("granted"), 0o644); err != nil {
		t.Fatal(err)
	}
	tree := worldFixture(t, roHost, rwHost, runHost)
	before := snapshot(t, tree)

	var out, errOut bytes.Buffer
	sb, err := New(Spec{
		Exec:       "/world",
		Args:       []string{roHost, rwHost, runHost, tree},
		Root:       tree,
		WorkDir:    "/etc",
		PathGrants: []PathGrant{{Path: roHost, Access: ReadOnly}, {Path: rwHost, Access: ReadWrite}},
		RuntimeDir: runHost,
		Stdout:     &out,
		Stderr:     &errOut,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if sb.Tier() != OS {
		t.Fatalf("Tier = %v, want os", sb.Tier())
	}
	es, err := sb.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if es.Code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", es.Code, errOut.String())
	}
	f := facts(out.String())
	for k, want := range map[string]string{
		"cwd":            filepath.Join(tree, "etc"),
		"env":            "0",
		"tree-read":      `"tree" err=false`,
		"tree-write-err": "true",
		"ro-read":        `"granted"`,
		"ro-read-err":    "false",
		"ro-write-err":   "true",
		"rw-write-err":   "false",
		"run-write-err":  "false",
		"proc-read":      syscall.EACCES.Error(),
		"dev-urandom":    "ok",
		"dev-null-write": "ok",
		"dev-kmsg":       syscall.EACCES.Error(),
		"socket-inet":    syscall.EAFNOSUPPORT.Error(),
		"socket-unix":    "ok",
		"dial-err":       "true",
		"nnp":            "1 err=false",
		"unshare":        syscall.EPERM.Error(),
		"keyctl":         syscall.EPERM.Error(),
		"io_uring_setup": syscall.EPERM.Error(),
	} {
		if f[k] != want {
			t.Errorf("%s = %q, want %q", k, f[k], want)
		}
	}
	if f["pid"] == "1" || f["pid"] == "" {
		t.Errorf("pid = %q: the OS row has no pid namespace", f["pid"])
	}
	if _, err := os.Stat(filepath.Join(rwHost, "probe")); err != nil {
		t.Errorf("read-write grant's write did not reach the host: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runHost, "sock")); err != nil {
		t.Errorf("rendezvous write did not reach the host: %v", err)
	}
	if after := snapshot(t, tree); after != before {
		t.Errorf("the tree was written:\nbefore: %s\nafter:  %s", before, after)
	}
}

// Without a Root the OS row allowlists "/" read and execute plus the
// five basic /dev pseudo-devices read/write (and any explicit grants):
// the host's root and /proc are readable while writes outside ReadWrite
// grants and RuntimeDir are denied, the environment is inherited, and
// the network is granted where stated and denied at the socket where
// not; the tier is OS.
func TestOSRowWithoutRoot(t *testing.T) {
	osHost(t)
	ungrantedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ungrantedDir, "marker"), []byte("granted"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, network := range []bool{false, true} {
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:    filepath.Join(worldTree, "world"),
			Args:    []string{ungrantedDir},
			Network: network,
			Stdout:  &out,
			Stderr:  os.Stderr,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if sb.Tier() != OS {
			t.Fatalf("Tier = %v, want os", sb.Tier())
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait: %+v %v\n%s", es, err, out.String())
		}
		f := facts(out.String())
		if f["proc-read"] != "ok" || f["root"] == "" || f["env"] == "0" {
			t.Errorf("network=%v: the world is not the host's: proc-read=%q root=%q env=%q", network, f["proc-read"], f["root"], f["env"])
		}
		if f["ro-read"] != `"granted"` || f["ro-read-err"] != "false" || f["ro-write-err"] != "true" {
			t.Errorf("network=%v: caller-owned ungranted dir: ro-read=%q ro-read-err=%q ro-write-err=%q",
				network, f["ro-read"], f["ro-read-err"], f["ro-write-err"])
		}
		if f["proc-write"] != syscall.EACCES.Error() || f["dev-urandom"] != "ok" || f["dev-null-write"] != "ok" || f["dev-dir-write-err"] != "true" || f["write-root-err"] != "true" || f["mkdir-root-err"] != "true" {
			t.Errorf("network=%v: host write confinement failed: proc-write=%q dev-urandom=%q dev-null-write=%q dev-dir-write-err=%q write-root-err=%q mkdir-root-err=%q",
				network, f["proc-write"], f["dev-urandom"], f["dev-null-write"], f["dev-dir-write-err"], f["write-root-err"], f["mkdir-root-err"])
		}
		wantInet := syscall.EAFNOSUPPORT.Error()
		if network {
			wantInet = "ok"
		}
		if f["socket-inet"] != wantInet || f["socket-unix"] != "ok" {
			t.Errorf("network=%v: socket-inet=%q socket-unix=%q", network, f["socket-inet"], f["socket-unix"])
		}
		if f["nnp"] != "1 err=false" || f["unshare"] != syscall.EPERM.Error() {
			t.Errorf("network=%v: hardening: nnp=%q unshare=%q", network, f["nnp"], f["unshare"])
		}
	}
}

// The OS row refuses before anything runs what it cannot deliver: a
// hostname, which it has no namespace to present; and, under a Root,
// an entrypoint the kernel could not load without the image-absolute
// layout — a script, a dynamically linked executable — or one built
// for a foreign machine. A read-only grant runs both under a Root and
// without one.
func TestOSRowRefusesUndeliverable(t *testing.T) {
	osHost(t)
	roHost := t.TempDir()
	tree := worldFixture(t, roHost, "grant-ro", "bin")
	if err := os.WriteFile(filepath.Join(tree, "bin", "script"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dynamic := filepath.Join(tree, "bin", "dynamic")
	if err := buildDynamic(dynamic); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"hostname", Spec{Exec: filepath.Join(tree, "world"), Network: true, Hostname: "x"}, "presents no hostname"},
		{"script", Spec{Exec: "/bin/script", Root: tree}, "static ELF entrypoints from the tree only"},
		{"dynamic", Spec{Exec: "/bin/dynamic", Root: tree}, "dynamically linked"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sb, err := New(c.spec)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			err = sb.Start(context.Background())
			if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Start = %v, want ErrUndeliverable naming %q", err, c.want)
			}
			if sb.Tier() != None {
				t.Errorf("Tier = %v after a refusal", sb.Tier())
			}
		})
	}
	for _, spec := range []Spec{
		{Exec: "/world", Root: tree, PathGrants: []PathGrant{{Path: roHost, Access: ReadOnly}}, Stdout: io.Discard, Stderr: io.Discard},
		{Exec: filepath.Join(tree, "world"), PathGrants: []PathGrant{{Path: roHost, Access: ReadOnly}}, Stdout: io.Discard, Stderr: io.Discard},
	} {
		sb, err := New(spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("read-only grant (Root=%q): %v", spec.Root, err)
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait (Root=%q): %+v %v", spec.Root, es, err)
		}
	}
}

// buildDynamic writes a dynamically linked executable at path: the
// smallest one the toolchain here produces, a C program where a C
// compiler is present, else this test binary's own dynamic loader
// exercised through a copy of a system binary that names one.
func buildDynamic(path string) error {
	f, err := elf.Open("/bin/sh")
	if err != nil {
		return fmt.Errorf("no dynamic executable at /bin/sh to copy: %w", err)
	}
	interp := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			interp = true
		}
	}
	f.Close()
	if !interp {
		return errors.New("/bin/sh is statically linked here; no dynamic executable to copy")
	}
	b, err := os.ReadFile("/bin/sh")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o755)
}

// The static-entrypoint check reads the ELF: a static executable
// passes, an interpreter-loaded one and a non-ELF file are refused,
// each naming why; the native check alone passes what it cannot
// read.
func TestCheckStaticELF(t *testing.T) {
	requireTree(t)
	if err := checkELF(filepath.Join(t.TempDir(), "absent"), false); err != nil {
		t.Errorf("the native check refused what it cannot read: %v", err)
	}
	if err := checkELF(filepath.Join(t.TempDir(), "absent"), true); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("the static check on an unreadable entrypoint: %v", err)
	}
	if err := checkELF(filepath.Join(worldTree, "world"), true); err != nil {
		t.Errorf("the static world probe refused: %v", err)
	}
	script := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkELF(script, true); err == nil || !strings.Contains(err.Error(), "static ELF entrypoints") {
		t.Errorf("a script: %v", err)
	}
	dynamic := filepath.Join(t.TempDir(), "dynamic")
	if err := buildDynamic(dynamic); err != nil {
		t.Skip(err)
	}
	if err := checkELF(dynamic, true); err == nil || !strings.Contains(err.Error(), "dynamically linked") {
		t.Errorf("a dynamic executable: %v", err)
	}
}

// The OS row's allowlist over a resolved world: the tree (or "/" when
// no tree is stated) readable and executable, the five basic /dev
// pseudo-devices read/write, a read-only grant readable and executable,
// and a read-write grant and the rendezvous directory with every right.
func TestLandlockRules(t *testing.T) {
	readExec := nslinux.LandlockRead() | nslinux.LandlockExecute()
	devRW := nslinux.LandlockDeviceRW()
	everything := nslinux.LandlockFS(3)
	binds := []bind{
		{Source: "/ro", Target: "/tree/ro", ReadOnly: true},
		{Source: "/hop", Host: "/real/rw", Target: "/tree/hop"},
	}
	got := landlockRules("/tree", binds, 3)
	want := []nslinux.LandlockRule{
		{Path: "/tree", Access: readExec},
		{Path: "/dev/null", Access: devRW},
		{Path: "/dev/zero", Access: devRW},
		{Path: "/dev/full", Access: devRW},
		{Path: "/dev/random", Access: devRW},
		{Path: "/dev/urandom", Access: devRW},
		{Path: "/ro", Access: readExec},
		{Path: "/real/rw", Access: everything},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rules under a root = %v, want %v", got, want)
	}
	got = landlockRules("", binds, 3)
	want = []nslinux.LandlockRule{
		{Path: "/", Access: readExec},
		{Path: "/dev/null", Access: devRW},
		{Path: "/dev/zero", Access: devRW},
		{Path: "/dev/full", Access: devRW},
		{Path: "/dev/random", Access: devRW},
		{Path: "/dev/urandom", Access: devRW},
		{Path: "/ro", Access: readExec},
		{Path: "/real/rw", Access: everything},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("rules without a root = %v, want %v", got, want)
	}
}

// landlockTCPChild restricts this process under a Landlock ruleset
// allowing every filesystem right, with the TCP rights denied where
// mode is "deny", and execs the world probe to connect: Landlock
// restricts the calling thread, and the exec carries it.
func landlockTCPChild(mode string) {
	abi, err := nslinux.LandlockABI()
	if err != nil {
		fmt.Println("child:", err)
		os.Exit(1)
	}
	rules := []nslinux.LandlockRule{{Path: "/", Access: nslinux.LandlockFS(abi)}}
	if err := nslinux.RestrictLandlock(abi, rules, mode == "deny"); err != nil {
		fmt.Println("child:", err)
		os.Exit(1)
	}
	world := os.Getenv(landlockTCPWorld)
	err = syscall.Exec(world, []string{world, "connect", os.Getenv(landlockTCPAddr)}, os.Environ())
	fmt.Println("child: exec:", err)
	os.Exit(1)
}

// Landlock's TCP rights are the OS row's supplementary network arm,
// applied beside the socket filter where the kernel handles them
// (ABI 4): a process restricted with them denied cannot connect a
// TCP socket, and one restricted without them can. The arm skips
// where the kernel's ABI has no TCP rights, unless
// SANDBOX_TEST_REQUIRE_LANDLOCK demands it.
func TestLandlockDeniesTCP(t *testing.T) {
	requireTree(t)
	abi, err := nslinux.LandlockABI()
	unavailable := ""
	if err != nil {
		unavailable = "Landlock is unavailable here: " + err.Error()
	} else if abi < 4 {
		unavailable = fmt.Sprintf("Landlock ABI %d here has no TCP rights (ABI 4)", abi)
	}
	testdemand.Live(t, "SANDBOX_TEST_REQUIRE_LANDLOCK", unavailable)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for mode, want := range map[string]string{"deny": syscall.EACCES.Error(), "allow": "ok"} {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), landlockTCPEnv+"="+mode, landlockTCPWorld+"="+filepath.Join(worldTree, "world"), landlockTCPAddr+"="+ln.Addr().String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, out)
		}
		if got := facts(string(out))["connect"]; got != want {
			t.Errorf("%s: connect = %q, want %q", mode, got, want)
		}
	}
}

// A grant that is a file, under a Root on the OS row: the rule on it
// carries the file's rights alone, so a read-only file reads and
// does not write, a read-write file writes, and the row applies —
// the kernel refuses a directory-only right on a file, which the
// verb drops.
func TestOSRowFileGrants(t *testing.T) {
	osHost(t)
	roHost := filepath.Join(t.TempDir(), "ro-file")
	rwHost := filepath.Join(t.TempDir(), "rw-file")
	for _, p := range []string{roHost, rwHost} {
		if err := os.WriteFile(p, []byte("granted"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tree := worldFixture(t)
	for _, p := range []string{roHost, rwHost} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(tree, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, p), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	sb, err := New(Spec{
		Exec:       "/world",
		Args:       []string{roHost, rwHost},
		Root:       tree,
		PathGrants: []PathGrant{{Path: roHost, Access: ReadOnly}, {Path: rwHost, Access: ReadWrite}},
		Stdout:     &out,
		Stderr:     &errOut,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %+v %v\n%s", es, err, errOut.String())
	}
	f := facts(out.String())
	for k, want := range map[string]string{
		"cwd":          tree, // the tree's root where no working directory is stated
		"ro-read":      `"granted"`,
		"ro-read-err":  "false",
		"ro-write-err": "true",
		"rw-write-err": "false",
	} {
		if f[k] != want {
			t.Errorf("%s = %q, want %q", k, f[k], want)
		}
	}
	if b, _ := os.ReadFile(rwHost); string(b) != "x" {
		t.Errorf("the read-write file reads %q after the write", b)
	}
}

// The OS row's bounds are the host's accounting, reported: a stated
// limit runs under rlimits or a delegated cgroup, never unaccounted;
// the CPU-time and open-files bounds are rlimits on every row.
func TestOSRowBounds(t *testing.T) {
	osHost(t)
	var out bytes.Buffer
	sb, err := New(Spec{Exec: filepath.Join(worldTree, "world"), Network: true, Limits: Limits{CPUSeconds: 60, MaxFiles: 64}, Stdout: &out, Stderr: os.Stderr})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %+v %v\n%s", es, err, out.String())
	}
	if sb.Tier() != OS {
		t.Fatalf("Tier = %v, want os", sb.Tier())
	}
	st, err := sb.Stats()
	if err != nil || (st.Accounting != AccountingRlimits && st.Accounting != AccountingCgroups) {
		t.Fatalf("Stats = %+v, %v: the bounds ran unaccounted", st, err)
	}
}

// A host reaching the OS row refuses a Strong demand before exec,
// the refusal naming the row reached and the namespaces it lacks,
// and admits an OS demand.
func TestMinTierOnAnOSHost(t *testing.T) {
	osHost(t)
	sb, err := New(Spec{Exec: filepath.Join(worldTree, "world"), Network: true, MinTier: Strong})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = sb.Start(context.Background())
	var te *TierError
	if !errors.As(err, &te) || te.Reached != OS || te.Required != Strong || len(te.Lacking) != 1 || !strings.Contains(te.Lacking[0], "forced") {
		t.Fatalf("Start = %v (%+v), want a tier refusal naming the OS row and the namespaces", err, te)
	}
	if sb.Tier() != None {
		t.Fatalf("Tier = %v after a refusal", sb.Tier())
	}
	sb, err = New(Spec{Exec: filepath.Join(worldTree, "world"), Network: true, MinTier: OS, Stdout: io.Discard})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start on the admitted row: %v", err)
	}
	if es, err := sb.Wait(); err != nil || es.Code != 0 || sb.Tier() != OS {
		t.Fatalf("Wait: %+v %v, tier %v", es, err, sb.Tier())
	}
}

// aliasEnv marks the child TestContainmentByIdentity re-execs in a
// mount namespace of its own, where it can bind-mount.
const aliasEnv = "SANDBOX_TEST_ALIAS_CHILD"

// TestContainmentByIdentity pins that containment and overlap are
// judged by the entry, not its spelling: a bind mount gives a
// directory a second spelling no canonical form unifies, and a grant
// through it — of the tree's parent, of the tree, of a directory
// within it, or of a directory another grant names — is refused as
// the same grant by its first spelling would be. The judgement runs
// in a child with a mount namespace of its own, where an unprivileged
// user may bind-mount.
func TestContainmentByIdentity(t *testing.T) {
	if os.Getenv(aliasEnv) != "1" {
		requireUserns(t)
		cmd := exec.Command(os.Args[0], "-test.run=^TestContainmentByIdentity$", "-test.v")
		cmd.Env = append(os.Environ(), aliasEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("the namespaced child: %v\n%s", err, out)
		}
		return
	}
	if err := nslinux.PrivatizeMounts(); err != nil {
		t.Fatalf("PrivatizeMounts: %v", err)
	}
	parent := t.TempDir()
	tree := filepath.Join(parent, "tree")
	for _, d := range []string{filepath.Join(tree, "sub"), filepath.Join(parent, "shared", "x")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tree, "payload"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Mkdir(alias, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(parent, alias, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting the tree's parent at %s: %v", alias, err)
	}
	t.Cleanup(func() { syscall.Unmount(alias, 0) })
	// Every grant has its entry in the tree, so nothing but the
	// judgement refuses it.
	for _, p := range []string{alias, filepath.Join(alias, "tree", "sub")} {
		if err := os.MkdirAll(filepath.Join(tree, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	none := func(string) error { return nil }
	shared := filepath.Join(parent, "shared")
	aliased := filepath.Join(alias, "shared")
	for _, c := range []struct {
		name string
		spec Spec
		want string
	}{
		{"the tree's parent", Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: alias, Access: ReadWrite}}}, "grant " + alias + " holds the tree"},
		{"the tree", Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: filepath.Join(alias, "tree"), Access: ReadWrite}}}, "is the tree"},
		{"a directory within the tree", Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: filepath.Join(alias, "tree", "sub"), Access: ReadWrite}}}, "lies within the tree"},
		{"the rendezvous directory over the tree's parent", Spec{Exec: "/payload", Root: tree, RuntimeDir: alias}, "runtime dir " + alias + " holds the tree"},
		{"two spellings of one host directory, no Root", Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: shared, Access: ReadOnly}, {Path: aliased, Access: ReadWrite}}}, "overlap"},
		{"a spelling within the other's, no Root", Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: shared, Access: ReadWrite}, {Path: filepath.Join(aliased, "x"), Access: ReadWrite}}}, "overlap"},
	} {
		_, err := resolveTree(c.spec, none)
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s through the alias: %v, want refused naming %q", c.name, err, c.want)
		}
	}
	// Under a Root the same two spellings land on two entries of the
	// tree, and are two intents over one host entry still.
	for _, p := range []string{shared, aliased} {
		if err := os.MkdirAll(filepath.Join(tree, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, err := resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: shared, Access: ReadOnly}, {Path: aliased, Access: ReadWrite}}}, none)
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlap") {
		t.Errorf("two spellings of one host directory under a Root: %v, want refused as overlapping", err)
	}
	// Two host directories whose entries in the tree are one — the
	// tree holding a bind mount of its own — are two intents over one
	// entry of the tree.
	ga, gb := t.TempDir(), t.TempDir()
	for _, p := range []string{ga, gb} {
		if err := os.MkdirAll(filepath.Join(tree, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mount(filepath.Join(tree, ga), filepath.Join(tree, gb), "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting inside the tree: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(filepath.Join(tree, gb), 0) })
	_, err = resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: ga, Access: ReadOnly}, {Path: gb, Access: ReadWrite}}}, none)
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlap") {
		t.Errorf("two grants landing on one entry of the tree: %v, want refused as overlapping", err)
	}
	// A grant reaches every mount beneath it: a directory holding a
	// bind of the tree's parent, of a directory within the tree, or
	// of another grant's directory, is refused as that grant would be.
	holding := func(source string) string {
		holder := t.TempDir()
		at := filepath.Join(holder, "m")
		if err := os.Mkdir(at, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mount(source, at, "", syscall.MS_BIND, ""); err != nil {
			t.Fatalf("bind-mounting %s beneath a grant: %v", source, err)
		}
		t.Cleanup(func() { syscall.Unmount(at, 0) })
		if err := os.MkdirAll(filepath.Join(tree, holder), 0o755); err != nil {
			t.Fatal(err)
		}
		return holder
	}
	up, in, over := holding(parent), holding(filepath.Join(tree, "sub")), holding(shared)
	for _, c := range []struct {
		name string
		spec Spec
		want string
	}{
		{"a bind of the tree's parent beneath a grant", Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: up, Access: ReadWrite}}}, "grant " + up + " holds the tree " + tree + " through "}, // the spelling met first: the mount beneath, or the tree's own spelling through it
		{"a bind of a directory within the tree beneath a grant", Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: in, Access: ReadWrite}}}, "lies within the tree " + tree + " through "},  // the bind's origin spelling, whichever is listed first
		{"a bind of another grant's directory beneath a grant, no Root", Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: over, Access: ReadWrite}, {Path: shared, Access: ReadOnly}}}, "overlap through "},
	} {
		_, err := resolveTree(c.spec, none)
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want refused naming %q", c.name, err, c.want)
		}
	}
	// The tree reached through a bind of a directory above it has
	// its origin's ancestors: a grant of one of them holds the tree.
	grafted := filepath.Join(t.TempDir(), "grafted")
	if err := os.Mkdir(grafted, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(filepath.Dir(parent), grafted, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting the tree's grandparent: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(grafted, 0) })
	graftedTree := filepath.Join(grafted, filepath.Base(parent), "tree")
	if err := os.MkdirAll(filepath.Join(graftedTree, filepath.Dir(parent)), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = resolveTree(Spec{Exec: "/payload", Root: graftedTree, PathGrants: []PathGrant{{Path: filepath.Dir(parent), Access: ReadWrite}}}, none)
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "holds the tree") {
		t.Errorf("the origin's ancestor granted over a tree reached through a bind: %v, want refused as holding the tree", err)
	}
	// A mount hidden beside the mounts a path reaches covers no
	// spelling: a tmpfs at x/y, a bind at x attached after it (which
	// hides it), a tmpfs at x/y/z through the bind; a tree reached
	// through a bind of x/y/z/parent keeps its spelling through x/y/z,
	// so a grant of x/y/z holds it.
	cv := t.TempDir()
	x, sdir := filepath.Join(cv, "x"), filepath.Join(cv, "S")
	for _, d := range []string{filepath.Join(x, "y"), filepath.Join(sdir, "y", "z")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, mnt := range []struct {
		source, at, fstype string
		flags              uintptr
	}{
		{"tmpfs", filepath.Join(x, "y"), "tmpfs", 0},
		{sdir, x, "", syscall.MS_BIND},
		{"tmpfs", filepath.Join(x, "y", "z"), "tmpfs", 0},
	} {
		if err := syscall.Mount(mnt.source, mnt.at, mnt.fstype, mnt.flags, ""); err != nil {
			t.Fatalf("mounting %s at %s: %v", mnt.source, mnt.at, err)
		}
		t.Cleanup(func() { syscall.Unmount(mnt.at, 0) })
	}
	o := filepath.Join(x, "y", "z")
	if err := os.MkdirAll(filepath.Join(o, "parent", "tree"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o, "parent", "tree", "payload"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	qo := filepath.Join(t.TempDir(), "q")
	if err := os.Mkdir(qo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(filepath.Join(o, "parent"), qo, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting the tree's parent: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(qo, 0) })
	if err := os.MkdirAll(filepath.Join(qo, "tree", o), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = resolveTree(Spec{Exec: "/payload", Root: filepath.Join(qo, "tree"), PathGrants: []PathGrant{{Path: o, Access: ReadWrite}}}, none)
	if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "holds the tree") {
		t.Errorf("a grant above the tree's origin, a sibling mount hidden beside the chain: %v, want refused as holding the tree", err)
	}
	// A mount beneath a grant the caller cannot read — under a
	// directory it owns and has closed — is judged where another
	// spelling of it can be read (a bind of the tree's parent, through
	// the parent's own spelling) and refuses the grant where none can
	// (a filesystem of its own): the caller may open the directory
	// from within the grant. The judgement runs on a thread with the
	// namespace's capabilities dropped, as the payload's are, so the
	// closed directory bars it.
	closed := func(source, fstype string, flags uintptr) string {
		holder := t.TempDir()
		locked := filepath.Join(holder, "locked")
		at := filepath.Join(locked, "m")
		if err := os.MkdirAll(at, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mount(source, at, fstype, flags, ""); err != nil {
			t.Fatalf("mounting %s beneath a closed directory: %v", source, err)
		}
		t.Cleanup(func() { syscall.Unmount(at, 0) })
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(locked, 0o700) })
		if err := os.MkdirAll(filepath.Join(tree, holder), 0o755); err != nil {
			t.Fatal(err)
		}
		return holder
	}
	bound, own := closed(parent, "", syscall.MS_BIND), closed("tmpfs", "tmpfs", 0)
	// A tree reached through a bind of its parent, the parent's own
	// spelling behind a directory the caller closed: the tree's origin
	// is barred, and a grant above it is not judged.
	lk := t.TempDir()
	origin := filepath.Join(lk, "locked", "parent")
	q := filepath.Join(t.TempDir(), "q")
	for _, d := range []string{filepath.Join(origin, "tree"), q} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(origin, "tree", "payload"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(origin, q, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting the tree's parent: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(q, 0) })
	if err := os.MkdirAll(filepath.Join(q, "tree", lk), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(lk, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(lk, "locked"), 0o700) })
	requireTree(t)
	worldBin := filepath.Join(worldTree, "world")
	worldBytes, err := os.ReadFile(worldBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "world"), worldBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	boundNull := filepath.Join(t.TempDir(), "bound-null")
	if err := os.WriteFile(boundNull, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/dev/null", boundNull, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting /dev/null at %s: %v", boundNull, err)
	}
	t.Cleanup(func() { syscall.Unmount(boundNull, 0) })
	if err := os.MkdirAll(filepath.Dir(filepath.Join(tree, boundNull)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, boundNull), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cleanMultiTree := worldFixture(t, own)
	if err := os.MkdirAll(filepath.Dir(filepath.Join(cleanMultiTree, boundNull)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanMultiTree, boundNull), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	disjoint := t.TempDir()
	errc := make(chan error, 1)
	go func() {
		if err := nslinux.DropAllCapabilities(); err != nil {
			errc <- err
			return
		}
		if _, err := os.Stat(filepath.Join(bound, "locked", "m")); err == nil {
			errc <- errors.New("the closed directory bars nothing: the arm proves nothing")
			return
		}
		_, err := resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: bound, Access: ReadWrite}}}, none)
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "holds the tree") {
			errc <- fmt.Errorf("a barred bind of the tree's parent beneath a grant: %v, want refused as holding the tree", err)
			return
		}
		twOwnTree, err := resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: own, Access: ReadWrite}}}, none)
		if err == nil {
			err = twOwnTree.checkUnread()
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "cannot be read (permission denied), so what it names is not judged against the tree") {
			errc <- fmt.Errorf("a barred filesystem beneath a grant: %v, want refused as unjudged", err)
			return
		}
		// Without a Root, a single grant or single rendezvous directory
		// holding a caller-barred submount is refused as unjudged by
		// checkUnread once positive overlap checks pass, while positive
		// pairwise and substrate-device overlaps take precedence over
		// unread submounts across all rows.
		twGrant, err := resolveTree(Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: own, Access: ReadWrite}}}, none)
		if err == nil {
			err = twGrant.checkUnread()
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "grant "+own+": its spelling ") || !strings.Contains(err.Error(), "cannot be read (permission denied), so what it names is not judged") {
			errc <- fmt.Errorf("a single rootless grant holding a barred submount: %v, want refused as unjudged", err)
			return
		}
		if _, err := resolveWorld(Spec{
			Exec:       worldBin,
			Network:    true,
			Limits:     Limits{CPUSeconds: 60},
			PathGrants: []PathGrant{{Path: own, Access: ReadWrite}},
		}, minimalRow(), 0); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "grant "+own+": its spelling ") || !strings.Contains(err.Error(), "cannot be read (permission denied), so what it names is not judged") {
			errc <- fmt.Errorf("Minimal row single ReadWrite grant holding a barred submount: %v, want refused by checkUnread", err)
			return
		}
		twRun, err := resolveTree(Spec{Exec: "/bin/true", RuntimeDir: own}, none)
		if err == nil {
			err = twRun.checkUnread()
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "runtime dir "+own+": its spelling ") || !strings.Contains(err.Error(), "cannot be read (permission denied), so what it names is not judged") {
			errc <- fmt.Errorf("a single rootless runtime dir holding a barred submount: %v, want refused as unjudged", err)
			return
		}
		twPairRunOwn, err := resolveTree(Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: disjoint, Access: ReadWrite}}, RuntimeDir: own}, none)
		if err == nil {
			err = twPairRunOwn.checkUnread()
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "runtime dir "+own+": its spelling ") || !strings.Contains(err.Error(), "so what it names is not judged against grant "+disjoint) {
			errc <- fmt.Errorf("barred runtime dir beside disjoint grant: %v, want runtime dir vs grant unread refusal", err)
			return
		}
		twPairGrantOwn, err := resolveTree(Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: own, Access: ReadWrite}}, RuntimeDir: disjoint}, none)
		if err == nil {
			err = twPairGrantOwn.checkUnread()
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "grant "+own+": its spelling ") || !strings.Contains(err.Error(), "so what it names is not judged against runtime dir "+disjoint) {
			errc <- fmt.Errorf("barred grant beside disjoint runtime dir: %v, want grant vs runtime dir unread refusal", err)
			return
		}
		twRO, err := resolveTree(Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: own, Access: ReadOnly}}}, none)
		if err != nil {
			errc <- fmt.Errorf("resolveTree on barred ReadOnly grant before substrate check: %v", err)
			return
		}
		if err := twRO.checkSubstrateDevices("writable substrate device", []string{own}, true, true); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlaps writable substrate device") {
			errc <- fmt.Errorf("positive substrate overlap did not precede unread submount: %v", err)
			return
		}
		for _, rootDir := range []string{tree, cleanMultiTree} {
			for _, r := range []row{strongRow(), osRow()} {
				if _, err := resolveWorld(Spec{
					Root:       rootDir,
					Exec:       "/world",
					PathGrants: []PathGrant{{Path: own, Access: ReadOnly}, {Path: boundNull, Access: ReadOnly}},
				}, r, 3); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlaps Linux execution substrate /dev/null") {
					errc <- fmt.Errorf("tier %v Root (%s) multi-grant positive substrate overlap after barred grant: %v, want /dev/null substrate overlap", r.tier, rootDir, err)
					return
				}
			}
		}
		for _, grants := range [][]PathGrant{
			{{Path: own, Access: ReadWrite}, {Path: own, Access: ReadOnly}},
			{{Path: own, Access: ReadWrite}, {Path: shared, Access: ReadWrite}, {Path: aliased, Access: ReadOnly}},
		} {
			if _, err := resolveTree(Spec{Exec: "/bin/true", PathGrants: grants}, none); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlap") {
				errc <- fmt.Errorf("rootless multi-grant positive overlap with barred grant (%+v): %v, want overlap", grants, err)
				return
			}
		}
		// The tree's own origin barred: a tree reached through a bind
		// of its parent, the parent's own spelling closed, is not
		// judged against a grant above that spelling.
		twBarredOrigin, err := resolveTree(Spec{Exec: "/payload", Root: filepath.Join(q, "tree"), PathGrants: []PathGrant{{Path: lk, Access: ReadWrite}}}, none)
		if err == nil {
			err = twBarredOrigin.checkUnread()
		}
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "cannot be read (permission denied), so grant "+lk+" is not judged against it") { // whichever barred spelling is met first: the closed parent's own, or one through an earlier bind above it
			errc <- fmt.Errorf("a grant above the tree's barred origin: %v, want refused as unjudged", err)
			return
		}
		errc <- nil
	}()
	if err := <-errc; err != nil {
		t.Error(err)
	}
	// A spelling of another directory through the same mount is no
	// alias of anything granted: the mount is not the overlap.
	other := filepath.Join(alias, "shared", "x")
	if err := os.MkdirAll(filepath.Join(tree, other), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: []PathGrant{{Path: other, Access: ReadWrite}}}, none); err != nil {
		t.Errorf("a directory through the alias, granted alone: %v", err)
	}
	// Bind mounts of /proc, /dev (or /dev/shm), and /dev/null onto clean
	// paths outside /proc and /dev — or mounted beneath a clean granted
	// directory — carry no symlink hop through /proc or /dev, and are
	// refused by host-entry identity and mount-origin lineage on both
	// Strong and OS rows, with and without a Root (even when /proc or
	// /dev carries an untriggered autofs submount such as binfmt_misc).
	type substrateBindCase struct {
		name  string
		path  string
		isDir bool
		want  string
	}
	var bindCases []substrateBindCase

	boundProcSub := filepath.Join(t.TempDir(), "bound-proc-kernel")
	if err := os.Mkdir(boundProcSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/proc/sys/kernel", boundProcSub, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting /proc/sys/kernel at %s: %v", boundProcSub, err)
	}
	t.Cleanup(func() { syscall.Unmount(boundProcSub, 0) })
	bindCases = append(bindCases, substrateBindCase{"bound-proc-sub", boundProcSub, true, "overlaps Linux execution substrate /proc"})

	boundProc := filepath.Join(t.TempDir(), "bound-proc")
	if err := os.Mkdir(boundProc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/proc", boundProc, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		t.Fatalf("bind-mounting /proc at %s: %v", boundProc, err)
	}
	t.Cleanup(func() { syscall.Unmount(boundProc, syscall.MNT_DETACH) })
	bindCases = append(bindCases, substrateBindCase{"bound-proc", boundProc, true, "overlaps Linux execution substrate /proc"})

	if fi, serr := os.Stat("/dev/shm"); serr == nil && fi.IsDir() {
		boundDevShm := filepath.Join(t.TempDir(), "bound-dev-shm")
		if err := os.Mkdir(boundDevShm, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mount("/dev/shm", boundDevShm, "", syscall.MS_BIND, ""); err != nil {
			t.Fatalf("bind-mounting /dev/shm at %s: %v", boundDevShm, err)
		}
		t.Cleanup(func() { syscall.Unmount(boundDevShm, 0) })
		bindCases = append(bindCases, substrateBindCase{"bound-dev-shm", boundDevShm, true, "overlaps Linux execution substrate /dev"})
	}
	boundDev := filepath.Join(t.TempDir(), "bound-dev")
	if err := os.Mkdir(boundDev, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/dev", boundDev, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		t.Fatalf("bind-mounting /dev at %s: %v", boundDev, err)
	}
	t.Cleanup(func() { syscall.Unmount(boundDev, syscall.MNT_DETACH) })
	bindCases = append(bindCases, substrateBindCase{"bound-dev", boundDev, true, "overlaps Linux execution substrate /dev"})

	bindCases = append(bindCases, substrateBindCase{"bound-null", boundNull, false, "overlaps Linux execution substrate /dev/null"})

	holder := t.TempDir()
	holderProc := filepath.Join(holder, "proc")
	if err := os.Mkdir(holderProc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/proc/sys/kernel", holderProc, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting /proc/sys/kernel at %s: %v", holderProc, err)
	}
	t.Cleanup(func() { syscall.Unmount(holderProc, 0) })
	bindCases = append(bindCases, substrateBindCase{"holder-proc-submount", holder, true, "overlaps Linux execution substrate /proc"})

	holderFull := t.TempDir()
	holderFullProc := filepath.Join(holderFull, "proc")
	if err := os.Mkdir(holderFullProc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/proc", holderFullProc, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		t.Fatalf("bind-mounting /proc at %s: %v", holderFullProc, err)
	}
	t.Cleanup(func() { syscall.Unmount(holderFullProc, syscall.MNT_DETACH) })
	bindCases = append(bindCases, substrateBindCase{"holder-full-proc-submount", holderFull, true, "overlaps Linux execution substrate /proc"})

	subTree := worldFixture(t)
	for _, bc := range bindCases {
		target := filepath.Join(subTree, bc.path)
		if bc.isDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	for _, rowCase := range []struct {
		name string
		r    row
	}{
		{"strong", strongRow()},
		{"os", osRow()},
	} {
		for _, rootCase := range []struct {
			name string
			root string
			exec string
		}{
			{"without-root", "", worldBin},
			{"with-root", subTree, "/world"},
		} {
			for _, access := range []Access{ReadOnly, ReadWrite} {
				for _, bc := range bindCases {
					spec := Spec{
						Root:       rootCase.root,
						Exec:       rootCase.exec,
						PathGrants: []PathGrant{{Path: bc.path, Access: access}},
					}
					_, rerr := resolveWorld(spec, rowCase.r, 3)
					if !errors.Is(rerr, ErrUndeliverable) || !strings.Contains(rerr.Error(), bc.want) {
						t.Errorf("%s/%s/access=%v/%s: resolveWorld = %v, want ErrUndeliverable containing %q",
							rowCase.name, rootCase.name, access, bc.name, rerr, bc.want)
					}
				}
			}
			for _, bc := range bindCases {
				if !bc.isDir {
					continue
				}
				spec := Spec{
					Root:       rootCase.root,
					Exec:       rootCase.exec,
					RuntimeDir: bc.path,
				}
				_, rerr := resolveWorld(spec, rowCase.r, 3)
				if !errors.Is(rerr, ErrUndeliverable) || !strings.Contains(rerr.Error(), bc.want) {
					t.Errorf("%s/%s/runtimeDir/%s: resolveWorld = %v, want ErrUndeliverable containing %q",
						rowCase.name, rootCase.name, bc.name, rerr, bc.want)
				}
			}
		}
	}

	tw, err := resolveTree(Spec{Exec: "/bin/true", PathGrants: []PathGrant{{Path: boundNull, Access: ReadOnly}}}, none)
	if err != nil {
		t.Fatalf("resolveTree(bound /dev/null): %v", err)
	}
	if err := checkOSRootSubstrate("", tw); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlaps Linux execution substrate /dev/null") {
		t.Errorf("checkOSRootSubstrate(bound /dev/null) = %v, want ErrUndeliverable naming /dev/null", err)
	}
	if err := tw.checkSubstrateDevices("writable substrate device", []string{"/dev/nonexistent-substrate-device", "/dev/null"}, true, true); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "read-only grant "+boundNull+" overlaps writable substrate device /dev/null") {
		t.Errorf("checkSubstrateDevices(readOnlyOnly, ignoreMissing) = %v, want read-only grant overlap naming /dev/null", err)
	}

	// A stated Root equal to a bind-mount of /dev or /proc (or a /proc
	// subdirectory), or a clean Root containing a submount that binds
	// /proc/sys/kernel or /dev/null, is refused with ErrUndeliverable on
	// both Strong and OS rows.
	type substrateRootCase struct {
		name string
		root string
		exec string
		want string
	}
	var rootCases []substrateRootCase
	mountBoundSubstrateRoot := func(dirName, srcDir, execEntry string, mountFlags, unmountFlags uintptr) string {
		dst := filepath.Join(t.TempDir(), dirName)
		if err := os.Mkdir(dst, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mount(srcDir, dst, "", mountFlags, ""); err != nil {
			t.Fatalf("bind-mounting %s at %s: %v", srcDir, dst, err)
		}
		t.Cleanup(func() { syscall.Unmount(dst, int(unmountFlags)) })
		execTarget := filepath.Join(dst, execEntry)
		if err := syscall.Mount(worldBin, execTarget, "", syscall.MS_BIND, ""); err != nil {
			t.Fatalf("bind-mounting world onto %s: %v", execTarget, err)
		}
		t.Cleanup(func() { syscall.Unmount(execTarget, 0) })
		return dst
	}

	rootBoundDev := mountBoundSubstrateRoot("root-bound-dev", "/dev", "null", syscall.MS_BIND|syscall.MS_REC, syscall.MNT_DETACH)
	rootCases = append(rootCases, substrateRootCase{"root-is-bound-dev", rootBoundDev, "/null", "overlaps Linux execution substrate /dev"})
	rootBoundProcSub := mountBoundSubstrateRoot("root-bound-proc-kernel", "/proc/sys/kernel", "ostype", syscall.MS_BIND, 0)
	rootCases = append(rootCases, substrateRootCase{"root-is-bound-proc-kernel", rootBoundProcSub, "/ostype", "overlaps Linux execution substrate /proc"})
	rootBoundProc := mountBoundSubstrateRoot("root-bound-proc", "/proc", "version", syscall.MS_BIND|syscall.MS_REC, syscall.MNT_DETACH)
	rootCases = append(rootCases, substrateRootCase{"root-is-bound-proc", rootBoundProc, "/version", "overlaps Linux execution substrate /proc"})

	treeWithProcSub := worldFixture(t)
	hostProcPoint := filepath.Join(treeWithProcSub, "hostproc")
	if err := os.Mkdir(hostProcPoint, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/proc/sys/kernel", hostProcPoint, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting /proc/sys/kernel at %s: %v", hostProcPoint, err)
	}
	t.Cleanup(func() { syscall.Unmount(hostProcPoint, 0) })
	rootCases = append(rootCases, substrateRootCase{"root-submount-proc-kernel", treeWithProcSub, "/world", "overlaps Linux execution substrate /proc"})

	treeWithDevNull := worldFixture(t)
	devNullPoint := filepath.Join(treeWithDevNull, "devnull")
	if err := os.WriteFile(devNullPoint, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("/dev/null", devNullPoint, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting /dev/null at %s: %v", devNullPoint, err)
	}
	t.Cleanup(func() { syscall.Unmount(devNullPoint, 0) })
	rootCases = append(rootCases, substrateRootCase{"root-submount-dev-null", treeWithDevNull, "/world", "overlaps Linux execution substrate /dev/null"})

	for _, rowCase := range []struct {
		name string
		r    row
	}{
		{"strong", strongRow()},
		{"os", osRow()},
	} {
		for _, rc := range rootCases {
			spec := Spec{Root: rc.root, Exec: rc.exec}
			if _, rerr := resolveWorld(spec, rowCase.r, 3); !errors.Is(rerr, ErrUndeliverable) || !strings.Contains(rerr.Error(), rc.want) {
				t.Errorf("%s/%s: resolveWorld = %v, want ErrUndeliverable containing %q", rowCase.name, rc.name, rerr, rc.want)
			}
		}
	}

	// An unstaged Root (already carrying real /proc and /dev directories,
	// StageRoot == false) with a writable non-nodev bind submount at
	// tree/sub and a separate ReadWrite PathGrant has /sub remounted
	// MS_RDONLY | MS_NODEV inside Strong while the ReadWrite grant stays
	// writable and the host backing directory remains writable outside.
	nonNodevTempDir := func() string {
		var sfs unix.Statfs_t
		if err := unix.Statfs("/var/tmp", &sfs); err == nil && sfs.Flags&unix.ST_NODEV == 0 {
			if d, merr := os.MkdirTemp("/var/tmp", "sandbox-unstaged-sub-*"); merr == nil {
				t.Cleanup(func() { _ = os.RemoveAll(d) })
				cd, cerr := canonical(d)
				if cerr != nil {
					t.Fatal(cerr)
				}
				return cd
			}
		}
		cd, err := canonical(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return cd
	}

	unstagedTree := nonNodevTempDir()
	if err := os.CopyFS(unstagedTree, os.DirFS(worldTree)); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"proc", "dev"} {
		if err := os.Mkdir(filepath.Join(unstagedTree, sub), 0o555); err != nil {
			t.Fatal(err)
		}
	}
	subBacking := nonNodevTempDir()
	subMount := filepath.Join(unstagedTree, "sub")
	if err := os.Mkdir(subMount, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(subBacking, subMount, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind-mounting writable submount at %s: %v", subMount, err)
	}
	t.Cleanup(func() { syscall.Unmount(subMount, 0) })
	var preSfs unix.Statfs_t
	if err := unix.Statfs(subMount, &preSfs); err != nil {
		t.Fatalf("statfs(%s) before Start: %v", subMount, err)
	}
	if preSfs.Flags&unix.ST_RDONLY != 0 {
		t.Fatalf("submount %s unexpectedly read-only before Start: flags=%#x", subMount, preSfs.Flags)
	}

	rwHost := nonNodevTempDir()
	if err := os.MkdirAll(filepath.Join(unstagedTree, rwHost), 0o755); err != nil {
		t.Fatal(err)
	}

	unstagedSpec := Spec{
		Root:       unstagedTree,
		Exec:       "/world",
		PathGrants: []PathGrant{{Path: rwHost, Access: ReadWrite}},
	}
	resolvedUnstaged, err := resolveWorld(unstagedSpec, strongRow(), 0)
	if err != nil {
		t.Fatalf("resolveWorld(unstaged submount): %v", err)
	}
	if resolvedUnstaged.stageRoot {
		t.Fatal("resolveWorld marked unstagedTree with proc and dev as stageRoot=true")
	}

	withHost(t, hostFacts{})
	rwTargetFile := filepath.Join(rwHost, "ok")
	var writeOut bytes.Buffer
	sbWrite, err := New(Spec{
		Root:       unstagedTree,
		Exec:       "/world",
		Args:       []string{"write", "/sub/escape", rwTargetFile},
		PathGrants: []PathGrant{{Path: rwHost, Access: ReadWrite}},
		Stdout:     &writeOut,
		Stderr:     &writeOut,
	})
	if err != nil {
		t.Fatalf("New(unstaged write probe): %v", err)
	}
	if err := sbWrite.Start(context.Background()); err != nil {
		t.Fatalf("Start(unstaged write probe): %v", err)
	}
	if es, err := sbWrite.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait(unstaged write probe) = %+v, %v\n%s", es, err, writeOut.String())
	}
	wf := facts(writeOut.String())
	if wf["/sub/escape"] != syscall.EROFS.Error() {
		t.Fatalf("write /sub/escape = %q, want %q (output:\n%s)", wf["/sub/escape"], syscall.EROFS.Error(), writeOut.String())
	}
	if wf[rwTargetFile] != "ok" {
		t.Fatalf("write %s = %q, want \"ok\" (output:\n%s)", rwTargetFile, wf[rwTargetFile], writeOut.String())
	}
	if _, err := os.Stat(filepath.Join(subBacking, "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("escape file unexpectedly created in submount backing dir: %v", err)
	}
	if got, err := os.ReadFile(rwTargetFile); err != nil || string(got) != "ok" {
		t.Fatalf("ReadWrite grant file %s = %q, %v; want \"ok\"", rwTargetFile, got, err)
	}

	var statfsOut bytes.Buffer
	sbStatfs, err := New(Spec{
		Root:       unstagedTree,
		Exec:       "/world",
		Args:       []string{"statfs", "/", "/sub", rwHost},
		PathGrants: []PathGrant{{Path: rwHost, Access: ReadWrite}},
		Stdout:     &statfsOut,
		Stderr:     &statfsOut,
	})
	if err != nil {
		t.Fatalf("New(unstaged statfs probe): %v", err)
	}
	if err := sbStatfs.Start(context.Background()); err != nil {
		t.Fatalf("Start(unstaged statfs probe): %v", err)
	}
	if es, err := sbStatfs.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait(unstaged statfs probe) = %+v, %v\n%s", es, err, statfsOut.String())
	}
	sf := facts(statfsOut.String())
	for _, roPath := range []string{"/", "/sub"} {
		if sf[roPath] != "rdonly:true,nodev:true" {
			t.Fatalf("statfs(%s) = %q, want \"rdonly:true,nodev:true\" (output:\n%s)", roPath, sf[roPath], statfsOut.String())
		}
	}
	if !strings.HasPrefix(sf[rwHost], "rdonly:false,") {
		t.Fatalf("statfs(%s) = %q, want rdonly:false (output:\n%s)", rwHost, sf[rwHost], statfsOut.String())
	}
	if err := os.WriteFile(filepath.Join(subBacking, "host-still-rw"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("outer mount lost write access to subBacking: %v", err)
	}
}

// A grant whose host path lies within the tree, or holds it, is
// refused under a Root on every row: the tree would be written
// through the grant.
func TestGrantWithinTreeRefused(t *testing.T) {
	tree := worldFixture(t)
	inside := filepath.Join(tree, "grant-rw")
	parent := filepath.Dir(tree)
	if err := os.MkdirAll(filepath.Join(tree, parent), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(tree, link); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		name string
		host hostFacts
	}{
		{"strong", hostFacts{}},
		{"os", hostFacts{namespaces: errors.New("forced"), landlockABI: 3}},
	} {
		withHost(t, r.host)
		for _, c := range []struct{ root, grant, want string }{
			{tree, inside, "grant " + inside + " lies within the tree"},
			{tree, parent, "grant " + parent + " holds the tree"},
			{"/", "/tmp", "grant /tmp lies within the tree /"},
			{tree, "/", "grant / holds the tree"},
			{"/", "/", "grant / is the tree /"},
			{tree, link, "grant " + link + " is the tree"}, // a symlink onto the tree
		} {
			exec := "/world"
			if c.root == "/" {
				exec = filepath.Join(worldTree, "world") // static, and in that tree
			}
			sb, err := New(Spec{Exec: exec, Root: c.root, PathGrants: []PathGrant{{Path: c.grant, Access: ReadWrite}}})
			if err != nil {
				t.Fatal(err)
			}
			err = sb.Start(context.Background())
			if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s row, root %s, grant %s: Start = %v, want ErrUndeliverable naming %q", r.name, c.root, c.grant, err, c.want)
			}
		}
		// The rendezvous directory is judged the same way, by its
		// own name; one absent on the host keeps its own refusal.
		sb, err := New(Spec{Exec: "/world", Root: tree, RuntimeDir: inside})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "runtime dir "+inside+" lies within the tree") {
			t.Errorf("%s row, rendezvous within the tree: %v", r.name, err)
		}
		sb, err = New(Spec{Exec: "/world", Root: tree, RuntimeDir: "/nonexistent-rendezvous"})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "runtime dir /nonexistent-rendezvous:") {
			t.Errorf("%s row, absent rendezvous: %v", r.name, err)
		}
	}
}

// The OS row's IPC with the host: where the kernel scopes it
// (Landlock ABI 6), a signal to the caller and a connection to an
// abstract unix socket the caller listens on are refused; below that
// ABI both reach the host, the exposure the spec names.
func TestOSRowScopesIPC(t *testing.T) {
	osHost(t)
	abi, _ := nslinux.LandlockABI()
	name := fmt.Sprintf("sandbox-test-%d", os.Getpid())
	ln, err := net.Listen("unix", "@"+name)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	tree := worldFixture(t)
	var out, errOut bytes.Buffer
	sb, err := New(Spec{Exec: "/world", Args: []string{"", "", "", "", name}, Root: tree, Stdout: &out, Stderr: &errOut})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait: %+v %v\n%s", es, err, errOut.String())
	}
	f := facts(out.String())
	want := "ok"
	if nslinux.LandlockScopesIPC(abi) {
		want = syscall.EPERM.Error()
	}
	if f["signal-parent"] != want || f["abstract-connect"] != want {
		t.Errorf("ABI %d: signal-parent=%q abstract-connect=%q, want %q", abi, f["signal-parent"], f["abstract-connect"], want)
	}
}

// Reach is Start's selection read ahead: it names the row this host
// reaches for a spec and what the host lacks for the rows above, by
// the same rule, and agrees with the tier a run on that host then
// reports.
func TestReachIsStartsSelection(t *testing.T) {
	requireTree(t)
	ns := errors.New("namespaces: forced")
	ll := errors.New("landlock: forced")
	for _, c := range []struct {
		name  string
		facts hostFacts
		spec  Spec
		want  Isolation
		below string
	}{
		{"strong", hostFacts{}, Spec{Exec: filepath.Join(worldTree, "world"), Network: true}, Strong, ""},
		{"os", hostFacts{namespaces: ns, landlockABI: 3}, Spec{Exec: filepath.Join(worldTree, "world"), Network: true}, OS, ns.Error()},
		{"minimal", hostFacts{namespaces: ns, landlock: ll}, Spec{Exec: filepath.Join(worldTree, "world"), Network: true, Limits: Limits{CPUSeconds: 60}}, Minimal, ns.Error() + "|" + ll.Error()},
	} {
		t.Run(c.name, func(t *testing.T) {
			withHost(t, c.facts)
			// The floor is not consulted: the answer names the row
			// reached, a floor above it being Start's refusal.
			c.spec.MinTier = Strong
			got, below, err := Reach(context.Background(), c.spec)
			if err != nil || got != c.want || strings.Join(below, "|") != c.below {
				t.Fatalf("Reach = %v %q %v, want %v lacking %q", got, below, err, c.want, c.below)
			}
			c.spec.MinTier = None
			if c.want == Strong {
				requireUserns(t)
			}
			if c.want == OS {
				osHost(t)
			}
			sb, err := New(c.spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if es, err := sb.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait: %+v %v", es, err)
			}
			if sb.Tier() != got {
				t.Fatalf("Start ran the %v row where Reach named %v", sb.Tier(), got)
			}
		})
	}
	// The network intent is the one thing of the spec the selection
	// reads: a host without a network namespace reaches Strong for a
	// granted network and the OS row for a denied one.
	t.Run("network intent", func(t *testing.T) {
		net := errors.New("network namespace: forced")
		withHost(t, hostFacts{netns: net, landlockABI: 3})
		granted, _, err := Reach(context.Background(), Spec{Exec: "/x", Network: true})
		if err != nil || granted != Strong {
			t.Fatalf("network granted reaches %v, %v", granted, err)
		}
		denied, below, err := Reach(context.Background(), Spec{Exec: "/x"})
		if err != nil || denied != OS || strings.Join(below, "|") != net.Error() {
			t.Fatalf("network denied reaches %v lacking %q, %v", denied, below, err)
		}
	})
}

// The namespace probe reads a refusal beneath a failed clone however
// wrapped: the sysctl's EPERM and the security module's EACCES both
// name a host without unprivileged user namespaces; any other errno
// is a fault of the probe.
func TestNamespaceRefusal(t *testing.T) {
	for _, c := range []struct {
		err  error
		want syscall.Errno
		ok   bool
	}{
		{&os.PathError{Op: "fork/exec", Path: "/proc/self/exe", Err: syscall.EPERM}, syscall.EPERM, true},
		{fmt.Errorf("wrapped: %w", &os.PathError{Op: "fork/exec", Path: "/proc/self/exe", Err: syscall.EACCES}), syscall.EACCES, true},
		{&os.PathError{Op: "fork/exec", Path: "/proc/self/exe", Err: syscall.ENOENT}, 0, false},
		{errors.New("no errno"), 0, false},
	} {
		if got, ok := refusal(c.err, namespaceRefusals()); got != c.want || ok != c.ok {
			t.Errorf("refusal(%v) = %v %v, want %v %v", c.err, got, ok, c.want, c.ok)
		}
	}
}

// forceRlimitAccounting overrides cgroup placement to false for the duration
// of t so rlimit fallback bounds (RLIMIT_AS, RLIMIT_NPROC) execute even on
// cgroup-delegated hosts.
func forceRlimitAccounting(t *testing.T) {
	t.Helper()
	h := nslinux.DefaultHierarchy()
	key := placementKey(h)
	placements.mu.Lock()
	saved, had := placements.results[key]
	if placements.results == nil {
		placements.results = map[string]probeResult[bool]{}
	}
	placements.results[key] = probeResult[bool]{value: false}
	placements.mu.Unlock()
	t.Cleanup(func() {
		placements.mu.Lock()
		defer placements.mu.Unlock()
		if had {
			placements.results[key] = saved
		} else {
			delete(placements.results, key)
		}
	})
}

// overrideMinimal makes every selection reach the Minimal row, the
// probes' answers set aside: the shared tests' name for it.
func overrideMinimal(t *testing.T) {
	t.Helper()
	refused := errors.New("set aside for the test")
	hostOverride = &hostFacts{namespaces: refused, netns: refused, seccompKill: refused, landlock: refused}
	t.Cleanup(func() { hostOverride = nil })
}

// TestStrongSupervisedSessionOrphanReapingSignalsStdioAndBounds verifies the
// default AsInit=false Strong contract:
//   - the payload runs as a non-init process (pid > 1, ppid == 1) leading its
//     own session and process group (pgid == pid, sid == pid);
//   - kill(0, SIGKILL) inside the payload stays confined to the payload's
//     session without harming the caller;
//   - orphaned descendants are promptly reaped while the payload continues to
//     run (both without CPUSeconds and under CPUSeconds + small MaxFiles);
//   - closing stdout/stderr in the payload immediately delivers EOF on the
//     caller's pipe without waiting for the payload or PID 1 to exit;
//   - Signal delivers SIGTERM, SIGABRT, SIGSTOP, and SIGCONT directly to the
//     non-init payload rather than hitting PID-1 SIGNAL_UNKILLABLE or Go's
//     init runtime crash handler;
//   - cgroup MaxProcs=1 and small MaxFiles=8 count only the payload subtree,
//     and non-executable files fail Start upfront with ErrUndeliverable.
func TestStrongSupervisedSessionOrphanReapingSignalsStdioAndBounds(t *testing.T) {
	requireTree(t)
	requireUserns(t)

	t.Run("session_and_non_init_identity", func(t *testing.T) {
		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"session"},
			Root:   worldTree,
			Stdout: &out,
			Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		es, err := sb.Wait()
		if err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
		}
		f := facts(out.String())
		pid, err := strconv.Atoi(f["pid"])
		if err != nil || pid <= 1 {
			t.Fatalf("pid = %q, want > 1 (out=%q)", f["pid"], out.String())
		}
		if f["ppid"] != "1" || f["pgid"] != f["pid"] || f["sid"] != f["pid"] {
			t.Fatalf("session facts = %v, want ppid=1 pgid=sid=pid=%d", f, pid)
		}
	})

	t.Run("kill_pgrp_zero_confined", func(t *testing.T) {
		sb, err := New(Spec{
			Exec: "/world",
			Args: []string{"kill-pgrp-zero"},
			Root: worldTree,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		es, err := sb.Wait()
		if err != nil || !es.Signaled || es.Signal != syscall.SIGKILL || es.Code != 128+int(syscall.SIGKILL) {
			t.Fatalf("Wait = %+v, %v, want SIGKILL (137)", es, err)
		}
	})

	for _, tc := range []struct {
		name   string
		limits Limits
	}{
		{"orphan_reap_default", Limits{}},
		{"orphan_reap_with_cpu_and_nofile", Limits{CPUSeconds: 15, MaxFiles: 16}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:   "/world",
				Args:   []string{"orphan-reap"},
				Root:   worldTree,
				Limits: tc.limits,
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			es, err := sb.Wait()
			if err != nil || es.Code != 0 {
				t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
			}
			if facts(out.String())["orphan-reaped"] != "true" {
				t.Fatalf("orphan grandchild was not reaped while payload ran: %q", out.String())
			}
		})

		t.Run(tc.name+"_clone_nosigchld", func(t *testing.T) {
			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:   "/world",
				Args:   []string{"orphan-clone-nosigchld"},
				Root:   worldTree,
				Limits: tc.limits,
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			es, err := sb.Wait()
			if err != nil || es.Code != 0 {
				t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
			}
			if facts(out.String())["clone-nosigchld-reaped"] != "true" {
				t.Fatalf("non-SIGCHLD clone(0) orphan was not reaped (__WALL): %q", out.String())
			}
		})
	}

	t.Run("intra_namespace_signals_to_pid1_absorbed", func(t *testing.T) {
		var out, errOut bytes.Buffer
		sb, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"signal-init"},
			Root:   worldTree,
			Stdout: &out,
			Stderr: &errOut,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		es, err := sb.Wait()
		if err != nil || es.Signaled || es.Code != 42 {
			t.Fatalf("Wait = %+v, %v (out=%q stderr=%q), want exit 42", es, err, out.String(), errOut.String())
		}
		if facts(out.String())["init-survived"] != "true" || errOut.Len() != 0 {
			t.Fatalf("init survival check failed: out=%q stderr=%q", out.String(), errOut.String())
		}
	})

	t.Run("pid1_dumpable_closed_all_threads_hardened_and_zero_fd_leak", func(t *testing.T) {
		// Deliberately hold an un-marked (non-CLOEXEC) descriptor on the host
		// across Start to verify neither PID 1 nor the payload inherits it.
		leakProbe, err := os.Open("/dev/null")
		if err != nil {
			t.Fatal(err)
		}
		nonCloexecFD, err := syscall.Dup(int(leakProbe.Fd()))
		_ = leakProbe.Close()
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(nonCloexecFD)

		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"inspect-pid1-and-fds"},
			Root:   worldTree,
			Stdout: &out,
			Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		es, err := sb.Wait()
		if err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
		}
		f := facts(out.String())
		if f["self-extra-fds"] != "0" {
			t.Fatalf("payload inherited extra file descriptors: %q", out.String())
		}
		if f["pid1-dumpable-blocked"] != "true" {
			t.Fatalf("PID 1 /proc/1/{fd,exe,map_files,mem,root,cwd} readable by payload: %q", out.String())
		}
		if f["pid1-all-threads-hardened"] != "true" {
			t.Fatalf("PID 1 sibling runtime threads retained capabilities or lacked seccomp/nnp: %q", out.String())
		}
	})

	t.Run("stage2_init_death_reported_without_nil_waiterr", func(t *testing.T) {
		marker := stage2DeathMarker()
		if marker == "" {
			t.Fatal("this binary's own path is unknown")
		}
		t.Cleanup(func() { _ = os.Remove(marker) })
		for _, tc := range []struct {
			mode     string
			wantCode string
		}{
			{"early", "exit status 4"},
			{"late", "exit status 5"},
			{"post-ack", "exit status 6"},
		} {
			if err := os.WriteFile(marker, []byte(tc.mode), 0o644); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:   "/world",
				Root:   worldTree,
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				_ = os.Remove(marker)
				t.Fatal(err)
			}
			err = sb.Start(context.Background())
			_ = os.Remove(marker)
			if err == nil || errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "must not act under "+envInit) || strings.Contains(err.Error(), "(<nil>)") || !strings.Contains(err.Error(), tc.wantCode) {
				_ = sb.Destroy()
				t.Fatalf("stage-2 %s death Start = %v, want init breach containing %q without (<nil>)", tc.mode, err, tc.wantCode)
			}
			if out.Len() != 0 || sb.Tier() != None {
				t.Fatalf("payload ran under stage-2 %s death: out=%q tier=%v", tc.mode, out.String(), sb.Tier())
			}
		}
		if cgroupPlacement(t) {
			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:   "/world",
				Root:   worldTree,
				Env:    []string{"BIG=" + strings.Repeat("x", 1<<20)},
				Limits: Limits{MemoryBytes: 512 << 10},
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				t.Fatal(err)
			}
			err = sb.Start(context.Background())
			if err == nil || strings.Contains(err.Error(), "(<nil>)") {
				_ = sb.Destroy()
				t.Fatalf("stage-2 pre-exec cgroup OOM Start = %v, want non-nil error without (<nil>)", err)
			}
			if out.Len() != 0 || sb.Tier() != None {
				t.Fatalf("payload ran under stage-2 pre-exec cgroup OOM: out=%q tier=%v", out.String(), sb.Tier())
			}
		}
	})

	t.Run("stdio_eof_tracks_payload_not_init", func(t *testing.T) {
		runDir := t.TempDir()
		tree := worldFixture(t, runDir)
		gateHost := filepath.Join(runDir, "gate")

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()

		sb, err := New(Spec{
			Exec:       "/world",
			Args:       []string{"stdio-close", gateHost},
			Root:       tree,
			RuntimeDir: runDir,
			Stdout:     pw,
			Stderr:     pw,
		})
		if err != nil {
			pw.Close()
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			pw.Close()
			t.Fatalf("Start: %v", err)
		}
		_ = pw.Close()
		defer sb.Destroy()

		readCh := make(chan string, 1)
		go func() {
			data, _ := io.ReadAll(pr)
			readCh <- string(data)
		}()
		select {
		case got := <-readCh:
			if strings.TrimSpace(got) != "stdio-ready" {
				t.Fatalf("stdout before exit = %q, want stdio-ready", got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("stdout pipe held open after payload closed FDs 1 and 2")
		}
		if err := os.WriteFile(gateHost, []byte("go"), 0o644); err != nil {
			t.Fatal(err)
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v", es, err)
		}
	})

	t.Run("signals_reach_non_init_payload_directly", func(t *testing.T) {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
			var errOut bytes.Buffer
			sb, err := New(Spec{
				Exec:   "/world",
				Args:   []string{"sleep"},
				Root:   worldTree,
				Stderr: &errOut,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Start(%v): %v", sig, err)
			}
			if err := sb.Signal(sig); err != nil {
				_ = sb.Destroy()
				t.Fatalf("Signal(%v): %v", sig, err)
			}
			es, err := sb.Wait()
			if err != nil || !es.Signaled || es.Signal != sig || es.Code != 128+int(sig) {
				t.Fatalf("Wait(%v) = %+v, %v (stderr=%q)", sig, es, err, errOut.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("Signal(%v) leaked init stderr: %q", sig, errOut.String())
			}
		}

		// On a non-Go C binary (/bin/sleep, whose SIGABRT disposition stays
		// SIG_DFL after startup), Signal(SIGABRT) terminates the payload by
		// signal without triggering PID 1's runtime.
		if _, err := os.Stat("/bin/sleep"); err == nil {
			var errOut bytes.Buffer
			sbAbrt, err := New(Spec{
				Exec:   "/bin/sleep",
				Args:   []string{"60"},
				Stderr: &errOut,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sbAbrt.Start(context.Background()); err != nil {
				t.Fatalf("Start(SIGABRT): %v", err)
			}
			if err := sbAbrt.Signal(syscall.SIGABRT); err != nil {
				_ = sbAbrt.Destroy()
				t.Fatalf("Signal(SIGABRT): %v", err)
			}
			es, err := sbAbrt.Wait()
			if err != nil || !es.Signaled || es.Signal != syscall.SIGABRT || es.Code != 128+int(syscall.SIGABRT) {
				t.Fatalf("Wait(SIGABRT) = %+v, %v (stderr=%q)", es, err, errOut.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("Signal(SIGABRT) leaked stderr: %q", errOut.String())
			}
		}

		// SIGSTOP + SIGCONT + SIGTERM directly control the payload.
		sb, err := New(Spec{
			Exec: "/world",
			Args: []string{"sleep"},
			Root: worldTree,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := sb.Signal(syscall.SIGSTOP); err != nil {
			_ = sb.Destroy()
			t.Fatalf("Signal(SIGSTOP): %v", err)
		}
		if err := sb.Signal(syscall.SIGCONT); err != nil {
			_ = sb.Destroy()
			t.Fatalf("Signal(SIGCONT): %v", err)
		}
		if err := sb.Signal(syscall.SIGTERM); err != nil {
			_ = sb.Destroy()
			t.Fatalf("Signal(SIGTERM): %v", err)
		}
		es, err := sb.Wait()
		if err != nil || !es.Signaled || es.Signal != syscall.SIGTERM {
			t.Fatalf("Wait after STOP/CONT/TERM = %+v, %v", es, err)
		}
		if err := sb.Signal(syscall.Signal(0)); !errors.Is(err, os.ErrProcessDone) {
			t.Fatalf("Signal after Wait = %v, want os.ErrProcessDone", err)
		}
	})

	t.Run("small_nofile_and_single_proc_cgroup_and_nonexec_refusal", func(t *testing.T) {
		for _, maxF := range []uint64{4, 8} {
			var out bytes.Buffer
			sb, err := New(Spec{
				Exec:   "/world",
				Args:   []string{"nofile"},
				Root:   worldTree,
				Limits: Limits{MaxFiles: maxF},
				Stdout: &out,
				Stderr: &out,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sb.Start(context.Background()); err != nil {
				t.Fatalf("Strong Start(MaxFiles=%d): %v", maxF, err)
			}
			want := fmt.Sprintf("nofile=%d/%d", maxF, maxF)
			if es, err := sb.Wait(); err != nil || es.Code != 0 || !strings.Contains(out.String(), want) {
				t.Fatalf("Strong Wait(MaxFiles=%d) = %+v, %v (out=%q), want %s", maxF, es, err, out.String(), want)
			}
		}

		if cgroupPlacement(t) {
			if _, err := os.Stat("/bin/sh"); err == nil {
				var shOut bytes.Buffer
				sb1, err := New(Spec{
					Exec:   "/bin/sh",
					Args:   []string{"-c", "echo single-ok"},
					Limits: Limits{MaxProcs: 1, MemoryBytes: 64 << 20},
					Stdout: &shOut,
					Stderr: &shOut,
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := sb1.Start(context.Background()); err != nil {
					t.Fatalf("Start(MaxProcs=1, MemoryBytes=64MiB): %v", err)
				}
				es, err := sb1.Wait()
				if err != nil || es.Code != 0 || strings.TrimSpace(shOut.String()) != "single-ok" {
					t.Fatalf("Wait(MaxProcs=1) = %+v, %v (out=%q), want exit 0 with single-ok", es, err, shOut.String())
				}
				st, err := sb1.Stats()
				if err != nil || st.Accounting != AccountingCgroups {
					t.Fatalf("Stats(MaxProcs=1) = %+v, %v, want AccountingCgroups", st, err)
				}
			}

			var forkOut bytes.Buffer
			sbFork, err := New(Spec{
				Exec:   "/world",
				Args:   []string{"fork"},
				Env:    []string{"GOMAXPROCS=1"},
				Root:   worldTree,
				Limits: Limits{MaxProcs: 5, MemoryBytes: 64 << 20},
				Stdout: &forkOut,
				Stderr: &forkOut,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sbFork.Start(context.Background()); err != nil {
				t.Fatalf("Start(MaxProcs=5, MemoryBytes=64MiB): %v", err)
			}
			esFork, err := sbFork.Wait()
			if err != nil || esFork.Code != 0 {
				t.Fatalf("Wait(MaxProcs=5) = %+v, %v (out=%q)", esFork, err, forkOut.String())
			}
			stFork, err := sbFork.Stats()
			if err != nil || stFork.Accounting != AccountingCgroups || stFork.ForksRefused == 0 {
				t.Fatalf("Stats(MaxProcs=5) = %+v, %v (out=%q), want AccountingCgroups with ForksRefused > 0", stFork, err, forkOut.String())
			}
		}
	})

	t.Run("rlimit_nproc_exact_budget_and_orphan_churn", func(t *testing.T) {
		forceRlimitAccounting(t)
		if _, err := os.Stat("/bin/sh"); err != nil {
			t.Skip("no /bin/sh available")
		}

		var churnOut bytes.Buffer
		sbChurn, err := New(Spec{
			Exec:   "/bin/sh",
			Args:   []string{"-c", `i=0; while [ "$i" -lt 30 ]; do (/bin/sh -c '(/bin/true >/dev/null 2>&1 &)'); i=$((i+1)); done; while set -- /proc/[0-9]*; [ "$#" -gt 2 ]; do :; done; echo churn-ok=true`},
			Limits: Limits{MemoryBytes: 32 << 20, CPUSeconds: 15},
			Stdout: &churnOut,
			Stderr: &churnOut,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sbChurn.Start(context.Background()); err != nil {
			t.Fatalf("Start(rlimits orphan-churn): %v", err)
		}
		if es, err := sbChurn.Wait(); err != nil || es.Code != 0 || facts(churnOut.String())["churn-ok"] != "true" {
			t.Fatalf("Wait(rlimits orphan-churn) = %+v, %v (out=%q)", es, err, churnOut.String())
		}
		if st, err := sbChurn.Stats(); err != nil || st.Accounting != AccountingRlimits {
			t.Fatalf("Stats(rlimits orphan-churn) = %+v, %v, want AccountingRlimits", st, err)
		}

		if !kernelAtLeast(5, 14) {
			return
		}

		// MaxProcs=1 under RLIMIT_NPROC: single-threaded payload runs cleanly.
		var out1 bytes.Buffer
		sb1, err := New(Spec{
			Exec: "/bin/sh",
			Args: []string{"-c", `echo "maxprocs1-ran=true"`},
			Limits: Limits{
				MaxProcs: 1,
			},
			Stdout: &out1,
			Stderr: &out1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb1.Start(context.Background()); err != nil {
			t.Fatalf("Start(RLIMIT_NPROC MaxProcs=1): %v", err)
		}
		if es1, err := sb1.Wait(); err != nil || es1.Code != 0 || facts(out1.String())["maxprocs1-ran"] != "true" {
			t.Fatalf("Wait(RLIMIT_NPROC MaxProcs=1) = %+v, %v (out=%q)", es1, err, out1.String())
		}

		// Exact-to-the-task RLIMIT_NPROC budget check past 60ms sysmon retake:
		// verifies /proc/1/task stays constant, all (8 - selfTasks) single-thread
		// children succeed, and child (8 - selfTasks + 1) fails with EAGAIN.
		var outExact bytes.Buffer
		sbExact, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"exact-nproc", "8"},
			Env:    []string{"GOMAXPROCS=1"},
			Root:   worldTree,
			Limits: Limits{MaxProcs: 8},
			Stdout: &outExact,
			Stderr: &outExact,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sbExact.Start(context.Background()); err != nil {
			t.Fatalf("Start(RLIMIT_NPROC exact-nproc): %v", err)
		}
		esExact, err := sbExact.Wait()
		if err != nil || esExact.Code != 0 {
			t.Fatalf("Wait(RLIMIT_NPROC exact-nproc) = %+v, %v (out=%q)", esExact, err, outExact.String())
		}
		fExact := facts(outExact.String())
		if fExact["init-tasks-stable"] != "true" || fExact["all-allowed-ok"] != "true" || fExact["extra-refused-eagain"] != "true" {
			t.Fatalf("RLIMIT_NPROC exact-nproc facts = %v (out=%q)", fExact, outExact.String())
		}
	})

	t.Run("caller_hard_nofile_below_64", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command(exe, "-test.run=^TestHelperHardNofile40$")
		child.Env = append(os.Environ(), "SANDBOX_TEST_HARD_NOFILE40=1")
		out, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("TestHelperHardNofile40 failed: %v\n%s", err, out)
		}
	})
}

func TestHelperHardNofile40(t *testing.T) {
	if os.Getenv("SANDBOX_TEST_HARD_NOFILE40") != "1" {
		return
	}
	requireTree(t)
	requireUserns(t)

	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatal(err)
	}
	if orig.Max < 40 {
		t.Skipf("RLIMIT_NOFILE.Max = %d < 40", orig.Max)
	}
	// Lower BOTH Cur and Max to 40 so Go's stdlib syscall.init() in the
	// re-exec'd _SANDBOX_INIT=1 and _SANDBOX_INIT=2 children cannot raise
	// RLIMIT_NOFILE back above 64, genuinely exercising the <64 relocation
	// fallback end-to-end.
	hardLow := syscall.Rlimit{Cur: 40, Max: 40}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &hardLow); err != nil {
		t.Fatalf("Setrlimit(40/40): %v", err)
	}

	var out bytes.Buffer
	sb, err := New(Spec{
		Exec:   "/world",
		Args:   []string{"session"},
		Root:   worldTree,
		Stdout: &out,
		Stderr: &out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start under hard RLIMIT_NOFILE=40: %v", err)
	}
	if es, err := sb.Wait(); err != nil || es.Code != 0 {
		t.Fatalf("Wait under hard RLIMIT_NOFILE=40 = %+v, %v (out=%q)", es, err, out.String())
	}

	nonExec := filepath.Join(t.TempDir(), "not-exec-hard-nofile")
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sbBad, err := New(Spec{Exec: nonExec})
	if err != nil {
		t.Fatal(err)
	}
	if err := sbBad.Start(context.Background()); !errors.Is(err, ErrUndeliverable) {
		_ = sbBad.Destroy()
		t.Fatalf("non-executable Start under hard RLIMIT_NOFILE=40 = %v, want ErrUndeliverable", err)
	}
}

// TestStrongAsInitPID1SemanticsAndRowRefusals verifies Spec.AsInit=true:
//   - on Strong, the payload runs directly as PID 1 in its own session,
//     sees only PID 1 in /proc, adopts reparented orphans itself, keeps
//     kill(0, SIGKILL) inside the sandbox, and ignores uncaught SIGTERM
//     per Linux PID-1 SIGNAL_UNKILLABLE until Destroy tears the namespace down;
//   - on Linux OS and Minimal rows (which have no PID namespace), Start
//     refuses AsInit upfront with ErrUndeliverable.
func TestStrongAsInitPID1SemanticsAndRowRefusals(t *testing.T) {
	requireTree(t)

	t.Run("strong_as_init", func(t *testing.T) {
		requireUserns(t)

		var out bytes.Buffer
		sb, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"session"},
			Root:   worldTree,
			AsInit: true,
			Stdout: &out,
			Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if es, err := sb.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait = %+v, %v (out=%q)", es, err, out.String())
		}
		f := facts(out.String())
		if f["pid"] != "1" || f["ppid"] != "0" || f["pgid"] != "1" || f["sid"] != "1" {
			t.Fatalf("AsInit session facts = %v, want pid=1 ppid=0 pgid=1 sid=1", f)
		}

		// /world full probe under AsInit sees proc-pids == "1".
		out.Reset()
		sbWorld, err := New(Spec{
			Exec:   "/world",
			Root:   worldTree,
			AsInit: true,
			Stdout: &out,
			Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sbWorld.Start(context.Background()); err != nil {
			t.Fatalf("Start(/world AsInit): %v", err)
		}
		if es, err := sbWorld.Wait(); err != nil || es.Code != 0 {
			t.Fatalf("Wait(/world AsInit) = %+v, %v", es, err)
		}
		if gotPids := facts(out.String())["proc-pids"]; gotPids != "1" {
			t.Fatalf("AsInit proc-pids = %q, want 1", gotPids)
		}

		// Orphaned grandchildren reparent directly to the payload (PID 1).
		out.Reset()
		sbOrphan, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"orphan-as-init"},
			Root:   worldTree,
			AsInit: true,
			Stdout: &out,
			Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sbOrphan.Start(context.Background()); err != nil {
			t.Fatalf("Start(orphan-as-init): %v", err)
		}
		if es, err := sbOrphan.Wait(); err != nil || es.Code != 0 || facts(out.String())["adopted-reaped"] != "true" {
			t.Fatalf("Wait(orphan-as-init) = %+v, %v (out=%q)", es, err, out.String())
		}

		// kill(0, SIGKILL) inside AsInit stays confined to PGID 1 inside the
		// sandbox (never reaching the caller's process group), while PID 1
		// itself ignores intra-namespace SIGKILL per pid_namespaces(7).
		out.Reset()
		sbKill0, err := New(Spec{
			Exec:   "/world",
			Args:   []string{"kill-pgrp-zero"},
			Root:   worldTree,
			AsInit: true,
			Stdout: &out,
			Stderr: &out,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sbKill0.Start(context.Background()); err != nil {
			t.Fatalf("Start(kill-pgrp-zero AsInit): %v", err)
		}
		if es, err := sbKill0.Wait(); err != nil || es.Code != 0 || facts(out.String())["survived-kill0"] != "true" {
			t.Fatalf("Wait(kill-pgrp-zero AsInit) = %+v, %v (out=%q), want exit 0 with survived-kill0=true", es, err, out.String())
		}

		// Uncaught default-disposition SIGTERM on PID 1 (/bin/sleep) is ignored
		// by the kernel until Destroy kills the namespace.
		if _, err := os.Stat("/bin/sleep"); err == nil {
			sbSleep, err := New(Spec{
				Exec:   "/bin/sleep",
				Args:   []string{"60"},
				AsInit: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := sbSleep.Start(context.Background()); err != nil {
				t.Fatalf("Start(/bin/sleep AsInit): %v", err)
			}
			if err := sbSleep.Signal(syscall.SIGTERM); err != nil {
				_ = sbSleep.Destroy()
				t.Fatalf("Signal(SIGTERM AsInit): %v", err)
			}
			waitDone := make(chan struct{})
			go func() {
				_, _ = sbSleep.Wait()
				close(waitDone)
			}()
			select {
			case <-waitDone:
				t.Fatal("AsInit PID 1 /bin/sleep terminated on uncaught SIGTERM")
			case <-time.After(150 * time.Millisecond):
			}
			if err := sbSleep.Destroy(); err != nil {
				t.Fatalf("Destroy(/bin/sleep AsInit): %v", err)
			}
			<-waitDone
		}
	})

	t.Run("os_row_refuses_as_init", func(t *testing.T) {
		osHost(t)
		sb, err := New(Spec{
			Exec:   filepath.Join(worldTree, "world"),
			AsInit: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) {
			_ = sb.Destroy()
			t.Fatalf("OS row Start(AsInit) = %v, want ErrUndeliverable", err)
		}
	})

	t.Run("minimal_row_refuses_as_init", func(t *testing.T) {
		overrideMinimal(t)
		sb, err := New(Spec{
			Exec:    filepath.Join(worldTree, "world"),
			Network: true,
			AsInit:  true,
			Limits:  Limits{CPUSeconds: 10},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); !errors.Is(err, ErrUndeliverable) {
			_ = sb.Destroy()
			t.Fatalf("Minimal row Start(AsInit) = %v, want ErrUndeliverable", err)
		}
	})
}

type badSignal struct{}

func (badSignal) String() string { return "bad" }
func (badSignal) Signal()        {}

func TestSupervisedInitHelpersUnit(t *testing.T) {
	// moveRawFDHigh & moveFileHigh
	if got, err := moveRawFDHigh(-1); err != nil || got != -1 {
		t.Fatalf("moveRawFDHigh(-1) = %d, %v; want -1, nil", got, err)
	}
	if got, err := moveRawFDHigh(0); err != nil || got != -1 {
		t.Fatalf("moveRawFDHigh(0) = %d, %v; want -1, nil", got, err)
	}
	if got, err := moveFileHigh(nil); err != nil || got != -1 {
		t.Fatalf("moveFileHigh(nil) = %d, %v; want -1, nil", got, err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origR := int(pr.Fd())
	highR, err := moveFileHigh(pr)
	if err != nil || highR < 64 {
		if highR > 0 {
			_ = syscall.Close(highR)
		}
		_ = pw.Close()
		t.Fatalf("moveFileHigh = %d, %v, want >= 64 (orig=%d)", highR, err, origR)
	}
	flags, err := unix.FcntlInt(uintptr(highR), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		_ = syscall.Close(highR)
		_ = pw.Close()
		t.Fatalf("moveFileHigh FD_CLOEXEC missing: flags=%#x err=%v", flags, err)
	}
	rawR, rawW, err := os.Pipe()
	if err != nil {
		_ = syscall.Close(highR)
		_ = pw.Close()
		t.Fatal(err)
	}
	rawWFD, err := syscall.Dup(int(rawW.Fd()))
	_ = rawW.Close()
	if err != nil {
		_ = rawR.Close()
		_ = syscall.Close(highR)
		_ = pw.Close()
		t.Fatal(err)
	}
	highW, err := moveRawFDHigh(rawWFD)
	if err != nil || highW < 64 {
		if highW > 0 {
			_ = syscall.Close(highW)
		}
		_ = rawR.Close()
		_ = syscall.Close(highR)
		_ = pw.Close()
		t.Fatalf("moveRawFDHigh = %d, %v, want >= 64", highW, err)
	}
	if err := writeStatusFD(-1, "ignored"); err != nil {
		t.Fatalf("writeStatusFD(-1) = %v, want nil", err)
	}
	if err := writeStatusFD(highW, "ok"); err != nil {
		t.Fatalf("writeStatusFD(valid) = %v", err)
	}
	_ = syscall.Close(highW)
	gotStatus, err := io.ReadAll(rawR)
	_ = rawR.Close()
	if err != nil || string(gotStatus) != "ok" {
		t.Fatalf("read status = %q, %v; want ok", gotStatus, err)
	}
	_ = syscall.Close(highR)
	highPW, err := moveFileHigh(pw)
	if err != nil {
		t.Fatalf("moveFileHigh(pw): %v", err)
	}
	if err := writeStatusFD(highPW, "broken"); !errors.Is(err, syscall.EPIPE) {
		_ = syscall.Close(highPW)
		t.Fatalf("writeStatusFD(closed reader) = %v, want EPIPE", err)
	}
	_ = syscall.Close(highPW)

	// Exercise dupFDHigh <64 fallback in-process (after syscall.init) and
	// error path on invalid descriptor, plus parseSupervisorFDs validation.
	if _, err := moveRawFDHigh(999999); err == nil {
		t.Fatal("moveRawFDHigh(invalid fd) = nil, want EBADF")
	}
	var origRL syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &origRL); err != nil {
		t.Fatal(err)
	}
	if origRL.Max >= 40 {
		lowRL := syscall.Rlimit{Cur: 40, Max: origRL.Max}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lowRL); err != nil {
			t.Fatal(err)
		}
		rLow, wLow, perr := os.Pipe()
		if perr != nil {
			_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &origRL)
			t.Fatal(perr)
		}
		relocFile, ferr := moveFileHigh(rLow)
		rawWLow, derr := syscall.Dup(int(wLow.Fd()))
		_ = wLow.Close()
		var relocRaw int
		var rerr error
		if derr == nil {
			relocRaw, rerr = moveRawFDHigh(rawWLow)
		}
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &origRL)
		if ferr != nil || relocFile < minRelocatedFD || relocFile >= 40 {
			if relocFile > 0 {
				_ = syscall.Close(relocFile)
			}
			if relocRaw > 0 {
				_ = syscall.Close(relocRaw)
			}
			t.Fatalf("moveFileHigh under Cur=40 = %d, %v; want in [%d, 40)", relocFile, ferr, minRelocatedFD)
		}
		if derr != nil || rerr != nil || relocRaw < minRelocatedFD || relocRaw >= 40 {
			_ = syscall.Close(relocFile)
			if relocRaw > 0 {
				_ = syscall.Close(relocRaw)
			}
			t.Fatalf("moveRawFDHigh under Cur=40 = %d, %v (dup=%v); want in [%d, 40)", relocRaw, rerr, derr, minRelocatedFD)
		}
		_ = syscall.Close(relocFile)
		_ = syscall.Close(relocRaw)
	}
	for _, badSpec := range []string{"", "1,2,3", "a,b,c,d,e,f", "-1,-1,2,6,7,8"} {
		if _, _, _, _, _, _, ok := parseSupervisorFDs(badSpec); ok {
			t.Fatalf("parseSupervisorFDs(%q) = true, want false", badSpec)
		}
	}
	if s, e, r, w, b, a, ok := parseSupervisorFDs("-1,12,13,14,15,16"); !ok || s != -1 || e != 12 || r != 13 || w != 14 || b != 15 || a != 16 {
		t.Fatalf("parseSupervisorFDs(valid) = %d,%d,%d,%d,%d,%d,%v", s, e, r, w, b, a, ok)
	}

	// countTasksAt & adjustSupervisedLateRlimits & parsePositiveDecimalBytes
	if tasks, err := countTasksAt("/proc/self/task"); err != nil || tasks == 0 {
		t.Fatalf("countTasksAt(/proc/self/task) = %d, %v; want >= 1", tasks, err)
	}
	if _, err := countTasksAt(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("countTasksAt(missing) = nil, want error")
	}
	emptyTasksDir := t.TempDir()
	if _, err := countTasksAt(emptyTasksDir); err == nil {
		t.Fatal("countTasksAt(empty) = nil, want error")
	}
	for _, bad := range []string{"", "0", "abc", "12x", "99999999999999999999999"} {
		if got, ok := parsePositiveDecimalBytes([]byte(bad)); ok {
			t.Fatalf("parsePositiveDecimalBytes(%q) = %d, true; want false", bad, got)
		}
	}
	if got, ok := parsePositiveDecimalBytes([]byte("42")); !ok || got != 42 {
		t.Fatalf("parsePositiveDecimalBytes(42) = %d, %v; want 42, true", got, ok)
	}
	if got := adjustSupervisedLateRlimits(nil, 4); len(got) != 0 {
		t.Fatalf("adjustSupervisedLateRlimits(nil) = %v", got)
	}
	mountsFile := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mountsFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := selectBounds(context.Background(), Limits{MaxFiles: 16, MaxProcs: 6}, &nslinux.Hierarchy{
		Root:           filepath.Join(t.TempDir(), "none"),
		ProcMounts:     mountsFile,
		ProcSelfCgroup: filepath.Join(t.TempDir(), "self"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if same := adjustSupervisedLateRlimits(b.late, 0); len(same) != len(b.late) {
		t.Fatalf("adjustSupervisedLateRlimits(initTasks=0) len=%d", len(same))
	}
	adj := adjustSupervisedLateRlimits(b.late, 5)
	for _, lim := range adj {
		switch lim.Resource {
		case unix.RLIMIT_NOFILE:
			if lim.Cur != 16 || lim.Max != 16 {
				t.Fatalf("RLIMIT_NOFILE mutated: %+v", lim)
			}
		case unix.RLIMIT_NPROC:
			if lim.Cur != 11 || lim.Max != 11 {
				t.Fatalf("RLIMIT_NPROC = %+v, want 11/11", lim)
			}
		}
	}
	bOverflow := append(b.late[:0:0], b.late...)
	for i := range bOverflow {
		if bOverflow[i].Resource == unix.RLIMIT_NPROC {
			bOverflow[i].Cur = ^uint64(0) - 2
			bOverflow[i].Max = ^uint64(0) - 1
		}
	}
	adjOverflow := adjustSupervisedLateRlimits(bOverflow, 5)
	for _, lim := range adjOverflow {
		if lim.Resource == unix.RLIMIT_NPROC && (lim.Cur != ^uint64(0) || lim.Max != ^uint64(0)) {
			t.Fatalf("RLIMIT_NPROC overflow clamp = %+v, want MaxUint64", lim)
		}
	}

	// Fail-closed Wait when supervisor init exits non-signaled without writing
	// a payload exit report frame (never forging init's exit code as payload's).
	if _, err := os.Stat("/bin/sh"); err == nil {
		er, ew, perr := os.Pipe()
		if perr != nil {
			t.Fatal(perr)
		}
		_ = ew.Close()
		fakeInit := exec.Command("/bin/sh", "-c", "exit 143")
		if serr := fakeInit.Start(); serr != nil {
			_ = er.Close()
			t.Fatal(serr)
		}
		fakeSB := &linuxSandbox{
			cmd:   fakeInit,
			exitR: er,
			sigFD: -1,
		}
		if es, werr := fakeSB.Wait(); werr == nil {
			t.Fatalf("Wait on unreported non-signaled supervisor exit = %+v, nil; want error", es)
		}
	}

	// serveSupervisedSignals ESRCH when already reaped & invalid signal errno
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	fd0Open, fd1Open := true, true
	t.Cleanup(func() {
		if fd0Open {
			_ = syscall.Close(fds[0])
		}
		if fd1Open {
			_ = syscall.Close(fds[1])
		}
	})
	var cmu sync.Mutex
	reapedFlag := false
	srvDone := make(chan struct{})
	srvReady := make(chan struct{})
	go func() {
		defer close(srvDone)
		serveSupervisedSignals(fds[1], os.Getpid(), &cmu, &reapedFlag, srvReady)
	}()
	<-srvReady
	// Signal 0 on live self succeeds (errno 0).
	var req [4]byte
	var resp [4]byte
	binary.LittleEndian.PutUint32(req[:], 0)
	if _, err := syscall.Write(fds[0], req[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Read(fds[0], resp[:]); err != nil || binary.LittleEndian.Uint32(resp[:]) != 0 {
		t.Fatalf("serveSupervisedSignals(sig 0) = %d, %v; want 0", binary.LittleEndian.Uint32(resp[:]), err)
	}
	// Mark childReaped -> returns ESRCH.
	cmu.Lock()
	reapedFlag = true
	cmu.Unlock()
	if _, err := syscall.Write(fds[0], req[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Read(fds[0], resp[:]); err != nil || syscall.Errno(int32(binary.LittleEndian.Uint32(resp[:]))) != syscall.ESRCH {
		t.Fatalf("serveSupervisedSignals(reaped) = %d, %v; want ESRCH", binary.LittleEndian.Uint32(resp[:]), err)
	}
	fd0Open = false
	_ = syscall.Close(fds[0])
	<-srvDone
	fd1Open = false
	_ = syscall.Close(fds[1])

	// Unsupported signal type & invalid signal errno on supervised sandbox
	requireTree(t)
	requireUserns(t)
	sb, err := New(Spec{Exec: "/world", Args: []string{"sleep"}, Root: worldTree})
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer sb.Destroy()
	if err := sb.Signal(badSignal{}); err == nil {
		t.Fatal("Signal(badSignal) = nil, want error")
	}
	if err := sb.Signal(syscall.Signal(9999)); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("Signal(9999) = %v, want EINVAL", err)
	}
}

// TestSupervisedStrongBypassesHostRuntimeBeforeExit verifies that the
// re-execed PID-1 supervisor exits directly via rawExit rather than Go's
// os.Exit(0) runtime hooks (such as ThreadSanitizer's 1000ms default
// atexit_sleep_ms stall under -race or host coverage/LSan exit hooks):
// five sequential supervised Strong runs must finish well below the 5s
// cumulative floor that os.Exit(0) under default -race would impose.
func TestSupervisedStrongBypassesHostRuntimeBeforeExit(t *testing.T) {
	requireTree(t)
	requireUserns(t)

	const runs = 5
	start := time.Now()
	for i := 0; i < runs; i++ {
		sb, err := New(Spec{
			Exec:    "/world",
			Args:    []string{"exit", "0"},
			Root:    worldTree,
			MinTier: Strong,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.Start(context.Background()); err != nil {
			t.Fatalf("run %d Start: %v", i, err)
		}
		if sb.Tier() != Strong {
			_ = sb.Destroy()
			t.Fatalf("run %d Tier = %v, want Strong", i, sb.Tier())
		}
		if st, err := sb.Wait(); err != nil || st.Code != 0 {
			t.Fatalf("run %d Wait = %+v, %v", i, st, err)
		}
	}
	if elapsed := time.Since(start); elapsed >= 4*time.Second {
		t.Fatalf("%d sequential supervised Strong runs took %v, want < 4s (no 1s per-run racefini atexit_sleep_ms stall)", runs, elapsed)
	}
}
