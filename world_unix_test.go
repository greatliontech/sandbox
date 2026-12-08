//go:build linux || darwin

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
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
