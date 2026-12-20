//go:build linux || darwin

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzClassifyStatus(f *testing.F) {
	seeds := [][]byte{
		[]byte(""),
		[]byte(statusExecing),
		[]byte(statusFailed + "chdir /x: ENOENT"),
		[]byte(statusApplyFailed + "pivot: ENOTDIR"),
		[]byte(statusExecing + statusFailed + "exec /x: EACCES"),
		[]byte(statusApplying),
		[]byte(statusApplying + statusFailed + "E2BIG"),
		[]byte(statusApplying + statusApplyFailed + "exec sandbox-exec: ENOENT"),
		[]byte(statusApplying + statusStaged),
		[]byte(statusApplying + statusStaged + statusFailed + "bound: EINVAL"),
		[]byte(statusApplying + statusStaged + statusExecing),
		[]byte(statusApplying + statusStaged + statusExecing + statusFailed + "exec: EACCES"),
		[]byte(statusApplying + statusStaged + statusApplyFailed + "decode"),
		[]byte(statusApplying + statusExecing),
		[]byte("garbage"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, status []byte) {
		if len(status) > 16<<10 {
			return
		}
		outcome, reason := classifyStatus(status)
		switch outcome {
		case initDied, initRefused, initApplyFailed, initExeced, initGarbled, initApplierDied, initStageDied:
		default:
			t.Fatalf("classifyStatus(%q) returned unknown outcome %d", status, outcome)
		}
		// initExeced may ONLY result from exact statusExecing or staged statusExecing.
		if outcome == initExeced {
			s := string(status)
			if s != statusExecing && s != statusApplying+statusStaged+statusExecing {
				t.Fatalf("classifyStatus(%q) returned initExeced for unexpected status", status)
			}
		}
		// Non-error outcomes must not report a reason.
		if outcome != initRefused && outcome != initApplyFailed && reason != "" {
			t.Fatalf("classifyStatus(%q) = (%v, %q), unexpected reason", status, outcome, reason)
		}
	})
}

func FuzzStatInTree(f *testing.F) {
	f.Add("/")
	f.Add("/file")
	f.Add("/file/")
	f.Add("/dir/sub/file")
	f.Add("/dir/linkdir/file")
	f.Add("/dir/linkfile-slash")
	f.Add("/dir/escape/../../etc/passwd")
	f.Add("/dir/loop")
	f.Add("/dir/abs")
	f.Add("/../../../file")
	f.Add("/file\x00bad")

	rawTree := f.TempDir()
	tree, err := canonical(rawTree)
	if err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "dir", "sub"), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "file"), []byte("rootfile"), 0o644); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "dir", "sub", "file"), []byte("subfile"), 0o644); err != nil {
		f.Fatal(err)
	}
	for _, link := range []struct {
		target string
		path   string
	}{
		{"sub/", filepath.Join(tree, "dir", "linkdir")},
		{"sub/file/", filepath.Join(tree, "dir", "linkfile-slash")},
		{"../../../../etc/passwd", filepath.Join(tree, "dir", "escape")},
		{"loop", filepath.Join(tree, "dir", "loop")},
		{"/dir/sub", filepath.Join(tree, "dir", "abs")},
	} {
		if err := os.Symlink(link.target, link.path); err != nil {
			f.Fatalf("symlink %s -> %s: %v", link.path, link.target, err)
		}
	}

	f.Fuzz(func(t *testing.T, p string) {
		if len(p) > 4<<10 {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		fi, resolved, err := statInTree(tree, p)
		if strings.ContainsRune(p, 0) {
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) {
				t.Fatalf("statInTree(%q) = (%v, %q, %v), want *os.PathError", p, fi, resolved, err)
			}
			return
		}
		if err != nil {
			return
		}
		if fi == nil || !strings.HasPrefix(resolved, "/") || filepath.Clean(resolved) != resolved {
			t.Fatalf("statInTree(%q) = (%v, %q, nil), want clean rooted path", p, fi, resolved)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("statInTree(%q) returned unresolved symlink %q", p, resolved)
		}
		if strings.HasSuffix(p, "/") && p != "/" && !fi.IsDir() {
			t.Fatalf("statInTree(%q) with trailing slash returned non-directory %q", p, resolved)
		}
		hostPath := filepath.Join(tree, resolved)
		if hostPath != tree && !strings.HasPrefix(hostPath, tree+string(filepath.Separator)) {
			t.Fatalf("statInTree(%q) escaped tree %q -> %q", p, tree, hostPath)
		}
	})
}
