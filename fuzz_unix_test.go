//go:build linux || darwin

package sandbox

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func FuzzClassifyStatus(f *testing.F) {
	seeds := [][]byte{
		[]byte(""),
		[]byte(statusExecing),
		[]byte(statusFailed + "chdir /x: ENOENT"),
		[]byte(statusFailed + statusErrno + "26:exec /x: text file busy"),
		[]byte(statusFailed + statusErrno + "9:badf"),
		[]byte(statusFailed + statusErrno + "10:child"),
		[]byte(statusFailed + statusErrno + "1_0:underscore"),
		[]byte(statusFailed + statusErrno + "0:zero"),
		[]byte(statusFailed + statusErrno + "01:leading-zero"),
		[]byte(statusFailed + statusErrno + "4294967295:max32"),
		[]byte(statusFailed + statusErrno + "4294967296:over32"),
		[]byte(statusApplyFailed + "pivot: ENOTDIR"),
		[]byte(statusExecing + statusFailed + "exec /x: EACCES"),
		[]byte(statusExecing + statusFailed + statusErrno + "13:exec /x: permission denied"),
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
		outcome, reason, errno := classifyStatus(status)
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
		// Non-error outcomes must not report a reason or errno.
		if outcome != initRefused && outcome != initApplyFailed && (reason != "" || errno != 0) {
			t.Fatalf("classifyStatus(%q) = (%v, %q, %v), unexpected reason/errno", status, outcome, reason, errno)
		}
		// Non-zero errnos must come from an exact canonical positive uint32 decimal frame.
		if errno != 0 {
			if uint64(errno) > math.MaxUint32 {
				t.Fatalf("classifyStatus(%q) returned out-of-range uint32 errno %d", status, uint64(errno))
			}
			wantFrame := statusErrno + strconv.FormatUint(uint64(errno), 10) + ":"
			if !strings.Contains(string(status), wantFrame) {
				t.Fatalf("classifyStatus(%q) = errno %d without canonical frame %q", status, uint64(errno), wantFrame)
			}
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

func FuzzWalkComposedTree(f *testing.F) {
	f.Add("/")
	f.Add("/src/file")
	f.Add("/src/escape-up")
	f.Add("/src/abs-root")
	f.Add("/mnt/sub")
	f.Add("/mnt/sub/work/item")
	f.Add("/mnt/sub/work/..")
	f.Add("/single")
	f.Add("/single/")
	f.Add("/single/more")
	f.Add("/to-src")
	f.Add("/src/file\x00bad")

	tree, err := canonical(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	srcDir, err := canonical(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	workDir, err := canonical(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	singleDir, err := canonical(f.TempDir())
	if err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "etc"), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "etc", "conf"), []byte("c"), 0o644); err != nil {
		f.Fatal(err)
	}
	if err := os.Symlink("/src/file", filepath.Join(tree, "to-src")); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "file"), []byte("s"), 0o644); err != nil {
		f.Fatal(err)
	}
	if err := os.Symlink("../../../../etc/conf", filepath.Join(srcDir, "escape-up")); err != nil {
		f.Fatal(err)
	}
	if err := os.Symlink("/mnt/sub/work/item", filepath.Join(srcDir, "abs-root")); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "item"), []byte("w"), 0o644); err != nil {
		f.Fatal(err)
	}
	singleFile := filepath.Join(singleDir, "bin")
	if err := os.WriteFile(singleFile, []byte("b"), 0o755); err != nil {
		f.Fatal(err)
	}
	binds := []bind{
		{Source: srcDir, Host: srcDir, Target: filepath.Join(tree, "src"), TreeTarget: "/src"},
		{Source: workDir, Host: workDir, Target: filepath.Join(tree, "mnt/sub/work"), TreeTarget: "/mnt/sub/work"},
		{Source: singleFile, Host: singleFile, Target: filepath.Join(tree, "single"), TreeTarget: "/single"},
	}

	inDir := func(p, dir string) bool {
		return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
	}

	f.Fuzz(func(t *testing.T, p string) {
		if len(p) > 4<<10 {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		fi, resolved, hostPath, err := walkComposedTree(tree, binds, p, nil)
		if strings.ContainsRune(p, 0) {
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) {
				t.Fatalf("walkComposedTree(%q) = (%v, %q, %q, %v), want *os.PathError", p, fi, resolved, hostPath, err)
			}
			return
		}
		if err != nil {
			return
		}
		if fi == nil || !strings.HasPrefix(resolved, "/") || filepath.Clean(resolved) != resolved {
			t.Fatalf("walkComposedTree(%q) = (%v, %q, %q, nil), want clean rooted path", p, fi, resolved, hostPath)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("walkComposedTree(%q) returned unresolved symlink %q (%q)", p, resolved, hostPath)
		}
		if strings.HasSuffix(p, "/") && p != "/" && !fi.IsDir() {
			t.Fatalf("walkComposedTree(%q) with trailing slash returned non-directory %q", p, resolved)
		}
		if hostPath == "" {
			if resolved != "/mnt" && resolved != "/mnt/sub" {
				t.Fatalf("walkComposedTree(%q) returned empty hostPath for non-synthetic %q", p, resolved)
			}
			return
		}
		if !inDir(hostPath, tree) && !inDir(hostPath, srcDir) && !inDir(hostPath, workDir) && hostPath != singleFile {
			t.Fatalf("walkComposedTree(%q) escaped composed world -> %q (resolved=%q)", p, hostPath, resolved)
		}
	})
}
