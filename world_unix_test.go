//go:build linux || darwin

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// TestWorkDirWalkedThroughLink pins the working directory delivered
// under a Root as the rooted process resolves it: ".." after a
// symlink climbs from the link's target, not from the link.
func TestWorkDirWalkedThroughLink(t *testing.T) {
	tree := treeFor(t)
	if err := os.Mkdir(filepath.Join(tree, "etc", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("etc/sub", filepath.Join(tree, "l")); err != nil {
		t.Fatal(err)
	}
	w, err := resolveTree(Spec{Exec: "/payload", Root: tree, WorkDir: "/l/.."}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(tree, "etc"); w.hostWorkDir != want {
		t.Fatalf("hostWorkDir = %q, want %q", w.hostWorkDir, want)
	}
}

// TestStatInTreeTrailingSlash pins POSIX ENOTDIR semantics for
// trailing slashes on regular files and symlink targets.
func TestStatInTreeTrailingSlash(t *testing.T) {
	tree := treeFor(t)
	if err := os.MkdirAll(filepath.Join(tree, "dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "dir", "sub", "file"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/", filepath.Join(tree, "dir", "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/file/", filepath.Join(tree, "dir", "linkfile-slash")); err != nil {
		t.Fatal(err)
	}
	// Symlink with trailing slash to a directory followed by a regular file must succeed.
	if fi, got, err := statInTree(tree, "/dir/linkdir/file"); err != nil || fi.IsDir() || got != "/dir/sub/file" {
		t.Fatalf("statInTree(/dir/linkdir/file) = %v, %q, %v; want regular /dir/sub/file", fi, got, err)
	}
	// Symlink with trailing slash to a regular file must fail with ENOTDIR.
	if _, _, err := statInTree(tree, "/dir/linkfile-slash"); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("statInTree(/dir/linkfile-slash) = %v, want ENOTDIR", err)
	}
	// Direct path with trailing slash on a regular file must fail with ENOTDIR.
	if _, _, err := statInTree(tree, "/dir/sub/file/"); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("statInTree(/dir/sub/file/) = %v, want ENOTDIR", err)
	}
}

// TestWalkComposedTree pins resolution across [Root + binds]: crossing
// directory and single-file TreeTargets, traversing synthetic missing
// intermediate directories, chasing absolute and relative ".." symlinks
// across Root <-> bind boundaries, and enforcing ELOOP across mutual
// Root <-> bind symlink cycles.
func TestWalkComposedTree(t *testing.T) {
	tree := treeFor(t)
	if err := os.WriteFile(filepath.Join(tree, "etc", "marker"), []byte("in-root"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Shadowed entry in Root: /shadowed/item exists in Root as a directory,
	// while the bind over /shadowed exposes a regular file instead.
	if err := os.MkdirAll(filepath.Join(tree, "shadowed", "item"), 0o755); err != nil {
		t.Fatal(err)
	}

	srcHost := must(canonical(t.TempDir()))
	if err := os.MkdirAll(filepath.Join(srcHost, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	srcTool := filepath.Join(srcHost, "sub", "tool")
	if err := os.WriteFile(srcTool, []byte("elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/marker", filepath.Join(srcHost, "abs-to-root")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../etc/marker", filepath.Join(srcHost, "sub", "rel-to-root")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../mnt/sub/work/out", filepath.Join(srcHost, "to-nested-bind")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/loop-root", filepath.Join(srcHost, "loop-src")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/exe", filepath.Join(srcHost, "escape-proc")); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("/src/sub/tool", filepath.Join(tree, "link-to-src")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/src/loop-src", filepath.Join(tree, "loop-root")); err != nil {
		t.Fatal(err)
	}

	workHost := must(canonical(t.TempDir()))
	workOut := filepath.Join(workHost, "out")
	if err := os.WriteFile(workOut, []byte("out"), 0o644); err != nil {
		t.Fatal(err)
	}

	shadowHost := must(canonical(t.TempDir()))
	shadowItem := filepath.Join(shadowHost, "item")
	if err := os.WriteFile(shadowItem, []byte("shadowed-file"), 0o755); err != nil {
		t.Fatal(err)
	}

	singleFile := filepath.Join(must(canonical(t.TempDir())), "single.bin")
	if err := os.WriteFile(singleFile, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	binds := []bind{
		{Source: srcHost, Host: srcHost}, // empty TreeTarget ignored by lstatComposed
		{Source: srcHost, Host: srcHost, Target: filepath.Join(tree, "src"), TreeTarget: "/src"},
		{Source: workHost, Host: workHost, Target: filepath.Join(tree, "mnt/sub/work"), TreeTarget: "/mnt/sub/work"},
		{Source: shadowHost, Host: shadowHost, Target: filepath.Join(tree, "shadowed"), TreeTarget: "/shadowed"},
		{Source: singleFile, Host: singleFile, Target: filepath.Join(tree, "bin/single"), TreeTarget: "/bin/single"},
	}

	// Root symlink -> targeted grant file.
	fi, resolved, hp, err := walkComposedTree(tree, binds, "/link-to-src", nil)
	if err != nil || fi.IsDir() || resolved != "/src/sub/tool" || hp != srcTool {
		t.Fatalf("walkComposedTree(/link-to-src) = (%v, %q, %q, %v), want (/src/sub/tool, %q)", fi, resolved, hp, err, srcTool)
	}

	// Grant absolute symlink -> Root file (re-rooted at composed "/", never host "/").
	fi, resolved, hp, err = walkComposedTree(tree, binds, "/src/abs-to-root", nil)
	wantMarker := filepath.Join(tree, "etc", "marker")
	if err != nil || fi.IsDir() || resolved != "/etc/marker" || hp != wantMarker {
		t.Fatalf("walkComposedTree(/src/abs-to-root) = (%v, %q, %q, %v), want (/etc/marker, %q)", fi, resolved, hp, err, wantMarker)
	}

	// Grant relative ".." symlink -> steps out of /src back to "/" and clamps there.
	fi, resolved, hp, err = walkComposedTree(tree, binds, "/src/sub/rel-to-root", nil)
	if err != nil || fi.IsDir() || resolved != "/etc/marker" || hp != wantMarker {
		t.Fatalf("walkComposedTree(/src/sub/rel-to-root) = (%v, %q, %q, %v), want (/etc/marker, %q)", fi, resolved, hp, err, wantMarker)
	}

	// Grant relative symlink -> synthetic ancestor -> nested targeted grant.
	fi, resolved, hp, err = walkComposedTree(tree, binds, "/src/to-nested-bind", nil)
	if err != nil || fi.IsDir() || resolved != "/mnt/sub/work/out" || hp != workOut {
		t.Fatalf("walkComposedTree(/src/to-nested-bind) = (%v, %q, %q, %v), want (/mnt/sub/work/out, %q)", fi, resolved, hp, err, workOut)
	}

	// Shadowed directory in Root replaced by regular file in bind.
	fi, resolved, hp, err = walkComposedTree(tree, binds, "/shadowed/item", nil)
	if err != nil || fi.IsDir() || resolved != "/shadowed/item" || hp != shadowItem {
		t.Fatalf("walkComposedTree(/shadowed/item) = (%v, %q, %q, %v), want regular file %q", fi, resolved, hp, err, shadowItem)
	}

	// Synthetic intermediate directories traverse as directories (including "." and "..").
	for _, synthPath := range []string{"/mnt/sub", "/mnt/sub/.", "/mnt/sub/work/.."} {
		fi, resolved, hp, err = walkComposedTree(tree, binds, synthPath, nil)
		if err != nil || !fi.IsDir() || resolved != "/mnt/sub" || hp != "" {
			t.Fatalf("walkComposedTree(%q) = (%v, %q, %q, %v), want synthetic dir /mnt/sub", synthPath, fi, resolved, hp, err)
		}
		if fi.Name() != "sub" || fi.Size() != 0 || fi.Mode() != fs.ModeDir|0o755 || !fi.ModTime().IsZero() || fi.Sys() != nil {
			t.Fatalf("unexpected synthetic FileInfo metadata: name=%q size=%d mode=%v mod=%v sys=%v", fi.Name(), fi.Size(), fi.Mode(), fi.ModTime(), fi.Sys())
		}
	}
	if _, _, _, err := walkComposedTree(tree, binds, "/mnt/sub/absent", nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("walkComposedTree(/mnt/sub/absent) = %v, want ErrNotExist", err)
	}

	// Single-file bind resolves directly and refuses trailing slash or child segments with ENOTDIR.
	fi, resolved, hp, err = walkComposedTree(tree, binds, "/bin/single", nil)
	if err != nil || fi.IsDir() || resolved != "/bin/single" || hp != singleFile {
		t.Fatalf("walkComposedTree(/bin/single) = (%v, %q, %q, %v), want %q", fi, resolved, hp, err, singleFile)
	}
	for _, bad := range []string{"/bin/single/", "/bin/single/more"} {
		if _, _, _, err := walkComposedTree(tree, binds, bad, nil); !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("walkComposedTree(%q) = %v, want ENOTDIR", bad, err)
		}
	}

	// Mutual symlink loop across Root <-> bind hits ELOOP, while an exact
	// 40-hop chain across Root <-> bind succeeds and 41 hops fails with ELOOP.
	if _, _, _, err := walkComposedTree(tree, binds, "/loop-root", nil); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("walkComposedTree(/loop-root) = %v, want ELOOP", err)
	}
	for i := 1; i <= 41; i++ {
		name := fmt.Sprintf("hop-%d", i)
		prev := "/etc/marker"
		if i > 1 {
			if (i-1)%2 == 0 {
				prev = fmt.Sprintf("/src/hop-%d", i-1)
			} else {
				prev = fmt.Sprintf("/hop-%d", i-1)
			}
		}
		dst := filepath.Join(tree, name)
		if i%2 == 0 {
			dst = filepath.Join(srcHost, name)
		}
		if err := os.Symlink(prev, dst); err != nil {
			t.Fatal(err)
		}
	}
	if _, got40, _, err := walkComposedTree(tree, binds, "/src/hop-40", nil); err != nil || got40 != "/etc/marker" {
		t.Fatalf("walkComposedTree(40-hop chain) = (%q, %v), want (/etc/marker, nil)", got40, err)
	}
	if _, _, _, err := walkComposedTree(tree, binds, "/hop-41", nil); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("walkComposedTree(41-hop chain) = %v, want ELOOP", err)
	}

	// Visit callback observes symlink jump out of bind into /proc and aborts before touching /proc.
	sentinel := errors.New("forbidden proc hop")
	var visited []string
	_, _, _, err = walkComposedTree(tree, binds, "/src/escape-proc", func(tp string) error {
		visited = append(visited, tp)
		if tp == "/proc" {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) || !slices.Equal(visited, []string{"/src", "/src/escape-proc", "/proc"}) {
		t.Fatalf("visit trace = (%v, %v), want (%v, [/src /src/escape-proc /proc])", err, visited, sentinel)
	}

	// Visit callback also guards ".." transitions and root "/" lookups.
	dotDotSentinel := errors.New("forbidden dotdot target")
	if _, _, _, err := walkComposedTree(tree, binds, "/src/sub/..", func(tp string) error {
		if tp == "/src" && len(visited) > 0 {
			// allow first /src entry, reject stepping back to "/" on "/src/.."
		}
		return nil
	}); err != nil {
		t.Fatalf("walkComposedTree(/src/sub/..) = %v, want nil", err)
	}
	if _, _, _, err := walkComposedTree(tree, binds, "/src/..", func(tp string) error {
		if tp == "/" {
			return dotDotSentinel
		}
		return nil
	}); !errors.Is(err, dotDotSentinel) {
		t.Fatalf("walkComposedTree(/src/..) = %v, want %v", err, dotDotSentinel)
	}
	if _, _, _, err := walkComposedTree(tree, binds, "/", func(tp string) error {
		if tp == "/" {
			return dotDotSentinel
		}
		return nil
	}); !errors.Is(err, dotDotSentinel) {
		t.Fatalf("walkComposedTree(/) = %v, want %v", err, dotDotSentinel)
	}
}
