//go:build linux || darwin

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The unix rows' reading of the host: an entry's identity is its
// device and inode, ownership the effective user's, and a grant
// under a Root lands in the tree, which a row with mount namespaces
// presents at "/".

// identityOf reads an entry's identity: its device and inode.
func identityOf(p string) (identity, error) {
	st, err := stat(p)
	if err != nil {
		return identity{}, err
	}
	return identity{dev: uint64(st.Dev), ino: st.Ino}, nil
}

// ownsEntry reports whether the effective user owns the entry: the
// one a change of its permissions is allowed to.
func ownsEntry(p string) (bool, error) {
	st, err := stat(p)
	if err != nil {
		return false, err
	}
	return int(st.Uid) == os.Geteuid(), nil
}

// fileLinks counts the names a file has on the host.
func fileLinks(p string) (uint64, error) {
	st, err := stat(p)
	if err != nil {
		return 0, err
	}
	return uint64(st.Nlink), nil
}

func stat(p string) (*syscall.Stat_t, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%s: no inode", p)
	}
	return st, nil
}

// canonical is a path's canonical spelling: every symlink resolved.
func canonical(p string) (string, error) { return filepath.EvalSymlinks(p) }

// grantsLandInTree: a grant under a Root lands on the entry the
// caller placed in the tree at the grant's own path, where a row
// presenting the tree at "/" binds it (docs/specs/sandbox.md, "Root
// is world-restriction").
const grantsLandInTree = true

// resolveInWorld resolves a tree-absolute path across canonical root
// overlaid with binds and substrateDirs (when non-empty), returning the
// resolved FileInfo, clean tree-absolute path, and backing host path
// (empty for synthesized directories).
func resolveInWorld(root string, binds []bind, substrateDirs []string, p string, visit func(treePath string) error) (os.FileInfo, string, string, error) {
	return walkComposedTreeWithSubstrate(root, binds, substrateDirs, p, visit)
}

// statInTree stats a tree-absolute path the way the pivoted process
// will see it: symlinks are chased inside the tree, an absolute
// target re-rooted at the tree and ".." clamped at it, with the
// kernel's own bound on chained links. root must be canonical.
func statInTree(root, p string) (os.FileInfo, string, error) {
	return walkInTree(root, p, nil)
}

// walkInTree walks a tree-absolute path inside canonical root the way
// the kernel resolves it, invoking visit (when non-nil) on every
// intermediate and final tree-absolute path before touching it on disk
// so callers can refuse hops through forbidden subtrees before Lstat
// or Readlink evaluates them.
func walkInTree(root, p string, visit func(treePath string) error) (os.FileInfo, string, error) {
	fi, resolved, _, err := walkComposedTreeWithSubstrate(root, nil, nil, p, visit)
	return fi, resolved, err
}

type syntheticDirInfo struct{ name string }

func (d syntheticDirInfo) Name() string       { return d.name }
func (d syntheticDirInfo) Size() int64        { return 0 }
func (d syntheticDirInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o755 }
func (d syntheticDirInfo) ModTime() time.Time { return time.Time{} }
func (d syntheticDirInfo) IsDir() bool        { return true }
func (d syntheticDirInfo) Sys() any           { return nil }

func lstatComposed(root string, binds []bind, substrateDirs []string, treePath string) (os.FileInfo, string, error) {
	for _, b := range binds {
		if b.TreeTarget == "" {
			continue
		}
		if treePath == b.TreeTarget {
			hp := b.hostSource()
			fi, err := os.Lstat(hp)
			return fi, hp, err
		}
		if within(treePath, b.TreeTarget) {
			rel := strings.TrimPrefix(treePath, b.TreeTarget+"/")
			hp := filepath.Join(b.hostSource(), rel)
			fi, err := os.Lstat(hp)
			return fi, hp, err
		}
	}
	hp := filepath.Join(root, treePath)
	fi, err := os.Lstat(hp)
	if errors.Is(err, os.ErrNotExist) {
		for _, sub := range substrateDirs {
			if treePath == sub {
				return syntheticDirInfo{name: path.Base(treePath)}, "", nil
			}
		}
		for _, b := range binds {
			if b.TreeTarget != "" && within(b.TreeTarget, treePath) {
				return syntheticDirInfo{name: path.Base(treePath)}, "", nil
			}
		}
	}
	return fi, hp, err
}

// walkComposedTree walks a tree-absolute path across canonical root
// overlaid with binds.
func walkComposedTree(root string, binds []bind, p string, visit func(treePath string) error) (os.FileInfo, string, string, error) {
	return walkComposedTreeWithSubstrate(root, binds, nil, p, visit)
}

// walkComposedTreeWithSubstrate walks a tree-absolute path across
// canonical root overlaid with binds and synthesized substrateDirs the
// way the pivoted kernel resolves it: crossing a bind's TreeTarget
// transitions into b.hostSource(), missing intermediate ancestor
// directories of binds (and absent substrateDirs) traverse as synthetic
// directories, symlinks inside root or b.hostSource() re-root absolute
// targets at "/" of the composed world and step ".." at b.TreeTarget
// back out to path.Dir(b.TreeTarget), and visit (when non-nil) runs on
// every intermediate and final tree-absolute path before Lstat or
// Readlink touches it.
func walkComposedTreeWithSubstrate(root string, binds []bind, substrateDirs []string, p string, visit func(treePath string) error) (os.FileInfo, string, string, error) {
	const maxLinks = 40
	links := 0
	// rest holds the components still to walk; cur is the tree-absolute
	// directory resolved so far. The stated path is walked as written:
	// a lexical clean-up would apply ".." before the symlink it
	// follows, which is not what the kernel does.
	mustDir := strings.HasSuffix(p, "/") && p != "/"
	rest := strings.Split(strings.Trim(p, "/"), "/")
	cur := "/"
	for len(rest) > 0 {
		seg := rest[0]
		rest = rest[1:]
		switch seg {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			if visit != nil {
				if err := visit(cur); err != nil {
					return nil, "", "", err
				}
			}
			continue
		}
		next := filepath.Join(cur, seg)
		if visit != nil {
			if err := visit(next); err != nil {
				return nil, "", "", err
			}
		}
		fi, hostPath, err := lstatComposed(root, binds, substrateDirs, next)
		if err != nil {
			return nil, "", "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if len(rest) == 0 {
				if mustDir && !fi.IsDir() {
					return nil, "", "", &os.PathError{Op: "stat", Path: p, Err: syscall.ENOTDIR}
				}
				return fi, next, hostPath, nil
			}
			if !fi.IsDir() {
				return nil, "", "", &os.PathError{Op: "stat", Path: p, Err: syscall.ENOTDIR}
			}
			cur = next
			continue
		}
		links++
		if links > maxLinks {
			return nil, "", "", &os.PathError{Op: "stat", Path: p, Err: syscall.ELOOP}
		}
		target, err := os.Readlink(hostPath)
		if err != nil {
			return nil, "", "", err
		}
		if strings.HasSuffix(target, "/") && len(rest) == 0 {
			mustDir = true
		}
		// The link's target is cleaned only of its spelling (trailing
		// slashes); its own ".." components are walked like any other.
		targetSegs := strings.Split(strings.Trim(target, "/"), "/")
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(targetSegs, rest...)
	}
	if visit != nil {
		if err := visit(cur); err != nil {
			return nil, "", "", err
		}
	}
	fi, hostPath, err := lstatComposed(root, binds, substrateDirs, cur)
	if err == nil && mustDir && !fi.IsDir() {
		return nil, "", "", &os.PathError{Op: "stat", Path: p, Err: syscall.ENOTDIR}
	}
	return fi, cur, hostPath, err
}
