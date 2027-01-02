//go:build linux || darwin || windows

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// bind is one path exposed into the world: the stated host source, its
// resolved canonical host path, the canonical target it lands on
// (inside the tree under a Root, the canonical host path otherwise),
// its clean tree-absolute target path when placed inside a Root, and
// whether it is read-only.
type bind struct {
	Source     string `json:"source"`
	Host       string `json:"host,omitempty"`
	Target     string `json:"target"`
	TreeTarget string `json:"tree_target,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
}

func (b bind) hostSource() string {
	if b.Host != "" {
		return b.Host
	}
	return b.Source
}

type missingTarget struct {
	rel      string
	dir      bool
	ancestor string
}

// treeWorld is the platform-neutral resolution of a spec's world: the
// canonical root where one is stated, the entrypoint and working
// directory resolved inside the world as tree-absolute paths (the
// stated paths otherwise), and the binds — each grant and the
// rendezvous directory at the canonical target it lands on. A
// platform's row maps it to its mechanism: a pivot and binds, an
// allowlist at host paths.
type treeWorld struct {
	root     string
	specRoot string
	exec     string
	workDir  string
	binds    []bind
	// hostCmd and hostWorkDir are the entrypoint and the working
	// directory as a row presenting the tree at its host path sees
	// them: inside the tree, the tree's root where no working
	// directory is stated — never the caller's; the stated paths
	// where there is no tree.
	hostCmd     string
	hostWorkDir string
	// runtime indexes the rendezvous directory's bind, -1 where none.
	runtime int
	// mounts, treeUnread, sources, targets, and missingTargets retain
	// the mount snapshot, resolved host/tree entries (parallel to
	// binds), and missing target stubs computed during resolution so
	// platform substrate checks reuse one mount reading and positive
	// overlap diagnoses precede fallback unread refusals.
	mounts         *mounts
	treeUnread     []string
	sources        []named
	targets        []named
	missingTargets []missingTarget
}

// hostNameMax is the longest hostname a row presents: the Linux
// kernel's (__NEW_UTS_LEN), which the darwin and windows rows,
// presenting none, never reach.
const hostNameMax = 64

// checkSpelling holds the spec's paths and hostname to their forms
// before any row reads them: absolute paths — tree-absolute under a
// Root, spelled from the tree's root with forward slashes on every
// platform; the host's own otherwise — clean forward-slash
// tree-absolute grant targets (other than "/") under a Root, and a
// hostname within the length a row could present.
func checkSpelling(spec Spec) error {
	abs := filepath.IsAbs
	if spec.Root != "" {
		abs = path.IsAbs
	}
	if !abs(spec.Exec) {
		return undeliverablef("exec %q is not an absolute path", spec.Exec)
	}
	if spec.WorkDir != "" && !abs(spec.WorkDir) {
		return undeliverablef("workdir %q is not an absolute path", spec.WorkDir)
	}
	if len(spec.Hostname) > hostNameMax {
		return undeliverablef("hostname %q is longer than %d bytes", spec.Hostname, hostNameMax)
	}
	for _, g := range spec.PathGrants {
		if g.Target == "" {
			continue
		}
		if spec.Root == "" {
			return undeliverablef("grant %s: target %q: target requires a Root", g.Path, g.Target)
		}
		if strings.ContainsRune(g.Target, 0) || !path.IsAbs(g.Target) || path.Clean(g.Target) != g.Target {
			return undeliverablef("grant %s: target %q is not a clean tree-absolute path", g.Path, g.Target)
		}
		if g.Target == "/" {
			return undeliverablef("grant %s: target / cannot replace Root", g.Path)
		}
	}
	return nil
}

// resolveWorldTree is the resolution non-pivoted rows begin with: the
// spec's spelling checked, the row's refusals applied, the tree
// resolved with the row's entrypoint check; the row then maps the
// tree world onto its mechanism.
func resolveWorldTree(spec Spec, r row, checkEntry func(hostPath string) error) (treeWorld, error) {
	if err := checkSpelling(spec); err != nil {
		return treeWorld{}, err
	}
	if err := r.refuses(spec); err != nil {
		return treeWorld{}, err
	}
	return resolveTree(spec, checkEntry)
}

// resolveTree checks, before anything runs, that every stated intent
// has somewhere to land, and resolves the world to canonical paths —
// the one place the grant-to-target mapping is computed, on every
// platform (docs/specs/sandbox.md, "Root is world-restriction").
func resolveTree(spec Spec, checkEntry func(hostPath string) error) (treeWorld, error) {
	t, err := resolveTreeBinds(spec)
	if err != nil {
		return treeWorld{}, err
	}
	if err := t.resolveExecAndWorkDir(spec, nil, nil, checkEntry, nil, nil); err != nil {
		return treeWorld{}, err
	}
	return t, nil
}

// resolveTreeBinds canonicalizes spec.Root (verifying it is a
// directory when stated) and resolves all PathGrants and RuntimeDir
// with host-entry containment against Root and pairwise non-overlap
// across both host sources and tree targets.
func resolveTreeBinds(spec Spec) (treeWorld, error) {
	t := treeWorld{exec: spec.Exec, workDir: spec.WorkDir, hostCmd: spec.Exec, hostWorkDir: spec.WorkDir, runtime: -1}
	var root string
	if spec.Root != "" {
		var err error
		root, err = canonical(spec.Root)
		if err != nil {
			return treeWorld{}, undeliverableCause(err, "root %s: %v", spec.Root, err)
		}
		fi, err := os.Stat(root)
		if err != nil {
			return treeWorld{}, undeliverableCause(err, "root %s: %v", spec.Root, err)
		}
		if !fi.IsDir() {
			return treeWorld{}, undeliverablef("root %s is not a directory", spec.Root)
		}
		t.root = root
		t.specRoot = spec.Root
		t.hostWorkDir = root
	}
	// The host entries the stated paths name, read once: a grant
	// whose host entry lies within the tree, or holds it — the host's
	// root over the tree's included — would make the tree writable
	// through the grant, which "never written" forbids; judged by
	// identity on the host entries before anything else is asked of
	// them, and again for overlap once the binds are resolved. The
	// paths are resolved before the mount table is read: resolving
	// walks through every directory on the way, which triggers an
	// automount there, and the mount it attaches must be in the table.
	type stated struct {
		path, target, what, host string
		readOnly                 bool
	}
	var paths []stated
	for _, g := range spec.PathGrants {
		paths = append(paths, stated{
			path:     g.Path,
			target:   g.Target,
			what:     "grant",
			readOnly: g.Access == ReadOnly,
		})
	}
	if spec.RuntimeDir != "" {
		paths = append(paths, stated{path: spec.RuntimeDir, what: "runtime dir"})
	}
	for i, p := range paths {
		if !filepath.IsAbs(p.path) || filepath.Clean(p.path) != p.path {
			continue // resolveGrant refuses it by name
		}
		if host, err := canonical(p.path); err == nil {
			paths[i].host = host
		} // else resolveGrant refuses it by name
	}
	var m *mounts
	if len(paths) > 0 {
		var err error
		if m, err = readMounts(); err != nil {
			return treeWorld{}, undeliverableCause(err, "the host's mounts: %v", err)
		}
	}
	byHost := make(map[string]named, len(paths))
	hostEntries := make([]named, len(paths))
	hasHost := make([]bool, len(paths))
	for i, p := range paths {
		if p.host == "" {
			continue
		}
		if cached, ok := byHost[p.host]; ok {
			hostEntries[i] = cached
			hasHost[i] = true
			continue
		}
		e, unread, err := hostEntry(m, p.host, true)
		if err != nil {
			return treeWorld{}, undeliverableCause(err, "%s %s: %v", p.what, p.path, err)
		}
		n := named{e, unread}
		byHost[p.host] = n
		hostEntries[i] = n
		hasHost[i] = true
	}
	if root != "" && len(paths) > 0 {
		tree, treeUnread, err := hostEntry(m, root, false)
		if err != nil {
			return treeWorld{}, undeliverableCause(err, "root %s: %v", spec.Root, err)
		}
		t.treeUnread = treeUnread
		for i, p := range paths {
			if !hasHost[i] {
				continue
			}
			switch rel, via := hostEntries[i].entry.judge(tree); rel {
			case sameEntry:
				return treeWorld{}, undeliverablef("%s %s is the tree %s%s", p.what, p.path, spec.Root, via)
			case withinEntry:
				return treeWorld{}, undeliverablef("%s %s lies within the tree %s%s", p.what, p.path, spec.Root, via)
			case holdsEntry:
				return treeWorld{}, undeliverablef("%s %s holds the tree %s%s", p.what, p.path, spec.Root, via)
			}
		}
	}
	// Overlap is judged by identity on the host entries and on the
	// entries they land on, where two stated spellings of one
	// directory — or a symlink into another grant's subtree — meet:
	// two intents over one host entry have no single delivery under
	// an allowlist, which unites their rights on the one inode, and
	// two over one entry of the tree none under binds.
	type placed struct {
		bind         bind
		source       named
		target       named
		ancestor     named
		missing      bool
		missingRel   string
		ancestorPath string
	}
	binds := make([]bind, 0, len(paths))
	placements := make([]placed, 0, len(paths))
	for i, p := range paths {
		gp, hostFI, err := resolveGrant(root, p.path, p.target, p.what)
		if err != nil {
			return treeWorld{}, err
		}
		if p.what == "runtime dir" {
			if !hostFI.IsDir() {
				return treeWorld{}, undeliverablef("runtime dir %s is not a directory", p.path)
			}
			t.runtime = len(binds)
		} else {
			gp.bind.ReadOnly = p.readOnly
		}
		if !hasHost[i] {
			return treeWorld{}, undeliverablef("%s %s: cannot be read", p.what, p.path)
		}
		src := hostEntries[i]
		pl := placed{
			bind:         gp.bind,
			source:       src,
			target:       src,
			missing:      gp.missing,
			missingRel:   gp.missingRel,
			ancestorPath: gp.ancestorPath,
		}
		if root != "" && grantsLandInTree {
			if !gp.missing {
				e, unread, err := hostEntry(m, gp.bind.Target, true)
				if err != nil {
					return treeWorld{}, undeliverableCause(err, "%s %s: %v", p.what, p.path, err)
				}
				pl.target = named{e, unread}
			} else {
				e, unread, err := hostEntry(m, gp.ancestorPath, false)
				if err != nil {
					return treeWorld{}, undeliverableCause(err, "%s %s: %v", p.what, p.path, err)
				}
				pl.ancestor = named{e, unread}
				pl.target = pl.ancestor
				t.missingTargets = append(t.missingTargets, missingTarget{
					rel:      gp.stageRel,
					dir:      gp.stageDir,
					ancestor: gp.ancestorPath,
				})
			}
		}
		binds = append(binds, gp.bind)
		placements = append(placements, pl)
	}
	for i, a := range placements {
		for _, b := range placements[i+1:] {
			if rel, via := a.source.entry.judge(b.source.entry); rel != apart {
				return treeWorld{}, undeliverablef("grants %s and %s overlap%s", a.bind.Source, b.bind.Source, via)
			}
			if root != "" && grantsLandInTree {
				if a.bind.TreeTarget == b.bind.TreeTarget || within(a.bind.TreeTarget, b.bind.TreeTarget) || within(b.bind.TreeTarget, a.bind.TreeTarget) {
					return treeWorld{}, undeliverablef("grants %s and %s overlap in the tree (%s and %s)", a.bind.Source, b.bind.Source, a.bind.TreeTarget, b.bind.TreeTarget)
				}
				switch {
				case !a.missing && !b.missing:
					if rel, via := a.target.entry.judge(b.target.entry); rel != apart {
						return treeWorld{}, undeliverablef("grants %s and %s overlap in the tree%s", a.bind.Source, b.bind.Source, via)
					}
				case !a.missing && b.missing:
					if rel, via := a.target.entry.judge(b.ancestor.entry); rel == sameEntry || rel == holdsEntry {
						return treeWorld{}, undeliverablef("grants %s and %s overlap in the tree%s", a.bind.Source, b.bind.Source, via)
					}
				case a.missing && !b.missing:
					if rel, via := b.target.entry.judge(a.ancestor.entry); rel == sameEntry || rel == holdsEntry {
						return treeWorld{}, undeliverablef("grants %s and %s overlap in the tree%s", a.bind.Source, b.bind.Source, via)
					}
				default:
					if rel, via := a.ancestor.entry.judge(b.ancestor.entry); rel == sameEntry &&
						(a.missingRel == b.missingRel || within("/"+a.missingRel, "/"+b.missingRel) || within("/"+b.missingRel, "/"+a.missingRel)) {
						return treeWorld{}, undeliverablef("grants %s and %s overlap in the tree%s", a.bind.Source, b.bind.Source, via)
					}
				}
			}
		}
	}
	sources := make([]named, len(placements))
	targets := make([]named, len(placements))
	for i, a := range placements {
		sources[i] = a.source
		targets[i] = a.target
	}
	t.binds = binds
	t.mounts = m
	t.sources = sources
	t.targets = targets
	return t, nil
}

// resolveExecAndWorkDir resolves spec.Exec and spec.WorkDir once
// against the world t represents (across [t.root + overlay] on pivoted
// rows, raw t.root on non-pivoted rooted rows, or "/" on rootless
// rows), invoking visitExec and visitWorkDir on intermediate and final
// steps where provided and checking the resolved host entrypoint via
// checkEntry.
func (t *treeWorld) resolveExecAndWorkDir(
	spec Spec,
	overlay []bind,
	substrateDirs []string,
	checkEntry func(hostPath string) error,
	visitExec func(treePath string) error,
	visitWorkDir func(treePath string) error,
) error {
	if t.root != "" {
		fi, resolved, execHost, err := resolveInWorld(t.root, overlay, substrateDirs, spec.Exec, visitExec)
		if err != nil {
			if errors.Is(err, ErrUndeliverable) {
				return err
			}
			return undeliverableCause(err, "exec %s is not in the tree: %v", spec.Exec, err)
		}
		if fi.IsDir() {
			return undeliverablef("exec %s is a directory in the tree", spec.Exec)
		}
		if err := checkEntry(execHost); err != nil {
			return undeliverableCause(err, "exec %s: %v", spec.Exec, err)
		}
		t.exec = resolved
		t.hostCmd = execHost
		t.workDir = ""
		t.hostWorkDir = t.root
		if spec.WorkDir != "" {
			// The directory delivered is the one resolved, never the
			// stated spelling joined to the tree: ".." in the stated
			// path is clamped at the tree by the resolution and would
			// climb out of it by the join.
			fi, wd, wdHost, err := resolveInWorld(t.root, overlay, substrateDirs, spec.WorkDir, visitWorkDir)
			if err != nil {
				if errors.Is(err, ErrUndeliverable) {
					return err
				}
				return undeliverableCause(err, "workdir %s is not in the tree: %v", spec.WorkDir, err)
			}
			if !fi.IsDir() {
				return undeliverablef("workdir %s is not a directory in the tree", spec.WorkDir)
			}
			t.workDir = wd
			t.hostWorkDir = wdHost
		}
		return nil
	}
	if visitExec == nil && visitWorkDir == nil {
		if err := checkEntry(spec.Exec); err != nil {
			return undeliverableCause(err, "exec %s: %v", spec.Exec, err)
		}
		return nil
	}
	fi, _, execHost, err := resolveInWorld("/", nil, nil, spec.Exec, visitExec)
	if err != nil {
		if errors.Is(err, ErrUndeliverable) {
			return err
		}
		return undeliverableCause(err, "exec %s: %v", spec.Exec, err)
	}
	if fi.IsDir() {
		return undeliverablef("exec %s is a directory", spec.Exec)
	}
	if err := checkEntry(execHost); err != nil {
		return undeliverableCause(err, "exec %s: %v", spec.Exec, err)
	}
	statedWD := spec.WorkDir
	if statedWD == "" {
		wd, err := os.Getwd()
		if err != nil {
			return undeliverableCause(err, "workdir: %v", err)
		}
		statedWD = wd
	}
	wdFI, resolvedWD, _, err := resolveInWorld("/", nil, nil, statedWD, visitWorkDir)
	if err != nil {
		if errors.Is(err, ErrUndeliverable) {
			return err
		}
		return undeliverableCause(err, "workdir %s: %v", statedWD, err)
	}
	if !wdFI.IsDir() {
		return undeliverablef("workdir %s is not a directory", statedWD)
	}
	t.workDir = resolvedWD
	t.hostWorkDir = resolvedWD
	return nil
}

// checkUnread refuses any root, grant, or rendezvous directory carrying
// an unjudged spelling (an untriggered automount or a submount or
// origin barred by a caller-owned directory) once positive containment,
// pairwise-overlap, and platform-substrate overlap judgements have
// found no concrete overlap to report first.
func (t treeWorld) checkUnread() error {
	what := func(i int) string {
		if i == t.runtime {
			return "runtime dir"
		}
		return "grant"
	}
	if t.root != "" {
		for i, b := range t.binds {
			if i < len(t.sources) && len(t.sources[i].unread) > 0 {
				return undeliverablef("%s %s: its spelling %s, so what it names is not judged against the tree", what(i), b.Source, t.sources[i].unread[0])
			}
			if len(t.treeUnread) > 0 {
				return undeliverablef("root %s: its spelling %s, so %s %s is not judged against it", t.specRoot, t.treeUnread[0], what(i), b.Source)
			}
		}
	}
	for i := range t.binds {
		for j := i + 1; j < len(t.binds); j++ {
			var srcI, srcJ, dstI, dstJ named
			if i < len(t.sources) {
				srcI = t.sources[i]
			}
			if j < len(t.sources) {
				srcJ = t.sources[j]
			}
			if i < len(t.targets) {
				dstI = t.targets[i]
			}
			if j < len(t.targets) {
				dstJ = t.targets[j]
			}
			for _, n := range []struct {
				own, other int
				where      named
			}{
				{i, j, srcI},
				{j, i, srcJ},
				{i, j, dstI},
				{j, i, dstJ},
			} {
				if len(n.where.unread) > 0 {
					return undeliverablef("%s %s: its spelling %s, so what it names is not judged against %s %s", what(n.own), t.binds[n.own].Source, n.where.unread[0], what(n.other), t.binds[n.other].Source)
				}
			}
		}
	}
	for i, b := range t.binds {
		if i < len(t.sources) && len(t.sources[i].unread) > 0 {
			return undeliverablef("%s %s: its spelling %s, so what it names is not judged", what(i), b.Source, t.sources[i].unread[0])
		}
		if i < len(t.targets) && len(t.targets[i].unread) > 0 {
			return undeliverablef("%s %s: its spelling %s, so what it names in the tree is not judged", what(i), b.Source, t.targets[i].unread[0])
		}
	}
	return nil
}

type subDev struct {
	path   string
	ent    entry
	unread []string
}

func resolveSubstrateDevices(m *mounts, devices []string, ignoreMissing bool) ([]subDev, *mounts, error) {
	type devCanon struct {
		stated string
		canon  string
	}
	devPaths := make([]devCanon, 0, len(devices))
	for _, p := range devices {
		cp, err := canonical(p)
		if err != nil {
			if ignoreMissing && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, undeliverableCause(err, "substrate device %s: %v", p, err)
		}
		devPaths = append(devPaths, devCanon{stated: p, canon: cp})
	}
	if len(devPaths) == 0 {
		return nil, m, nil
	}
	if m == nil {
		var err error
		if m, err = readMounts(); err != nil {
			return nil, nil, undeliverableCause(err, "the host's mounts: %v", err)
		}
	}
	devs := make([]subDev, 0, len(devPaths))
	for _, d := range devPaths {
		e, devUnread, err := hostEntry(m, d.canon, false)
		if err != nil {
			return nil, nil, undeliverableCause(err, "substrate device %s: %v", d.stated, err)
		}
		devs = append(devs, subDev{path: d.stated, ent: e, unread: devUnread})
	}
	return devs, m, nil
}

// checkSubstrateRoot verifies that t.root (mounts beneath included)
// does not overlap any substrate entry in devices by host-entry
// identity or mount-origin lineage. Any unjudged spelling on a device
// or on t.root is returned in unreadErr once every device has been
// checked for a positive overlap, so callers can check positive bind
// overlaps before falling back to unreadErr.
func (t treeWorld) checkSubstrateRoot(specRoot, substrate string, devices []string) (unreadErr, err error) {
	if t.root == "" {
		return nil, nil
	}
	devs, m, err := resolveSubstrateDevices(t.mounts, devices, false)
	if err != nil || len(devs) == 0 {
		return nil, err
	}
	rootEnt, rootUnread, err := hostEntry(m, t.root, true)
	if err != nil {
		return nil, undeliverableCause(err, "root %s: %v", specRoot, err)
	}
	for _, d := range devs {
		if rel, via := rootEnt.judge(d.ent); rel != apart {
			return nil, undeliverablef("root %s overlaps %s %s%s", specRoot, substrate, d.path, via)
		}
	}
	for _, d := range devs {
		if len(d.unread) > 0 {
			return undeliverablef("substrate device %s: its spelling %s, so root %s is not judged against it", d.path, d.unread[0], specRoot), nil
		}
	}
	if len(rootUnread) > 0 {
		return undeliverablef("root %s: its spelling %s, so what it names is not judged against %s", specRoot, rootUnread[0], substrate), nil
	}
	return nil, nil
}

// checkSubstrateDevices verifies that no checked bind in t overlaps any
// substrate device in devices by host-entry identity. When readOnlyOnly
// is true, only ReadOnly binds are checked; when ignoreMissing is true,
// absent device paths are skipped.
func (t treeWorld) checkSubstrateDevices(substrate string, devices []string, readOnlyOnly, ignoreMissing bool) error {
	unreadErr, err := t.judgeSubstrateDevices(substrate, devices, readOnlyOnly, ignoreMissing)
	if err != nil {
		return err
	}
	return unreadErr
}

func (t treeWorld) judgeSubstrateDevices(substrate string, devices []string, readOnlyOnly, ignoreMissing bool) (unreadErr, err error) {
	var checkIdx []int
	for i, b := range t.binds {
		if !readOnlyOnly || b.ReadOnly {
			checkIdx = append(checkIdx, i)
		}
	}
	if len(checkIdx) == 0 {
		return nil, nil
	}
	devs, m, err := resolveSubstrateDevices(t.mounts, devices, ignoreMissing)
	if err != nil || len(devs) == 0 {
		return nil, err
	}
	prefix := ""
	if readOnlyOnly {
		prefix = "read-only grant "
	}
	srcs := make([]named, len(checkIdx))
	for k, i := range checkIdx {
		if i < len(t.sources) {
			srcs[k] = t.sources[i]
			continue
		}
		b := t.binds[i]
		cp, err := canonical(b.hostSource())
		if err != nil {
			return nil, undeliverableCause(err, "%s: %v", b.Source, err)
		}
		e, unread, err := hostEntry(m, cp, true)
		if err != nil {
			return nil, undeliverableCause(err, "%s: %v", b.Source, err)
		}
		srcs[k] = named{entry: e, unread: unread}
	}
	for k, i := range checkIdx {
		b := t.binds[i]
		for _, d := range devs {
			if rel, via := srcs[k].entry.judge(d.ent); rel != apart {
				return nil, undeliverablef("%s%s overlaps %s %s%s", prefix, b.Source, substrate, d.path, via)
			}
		}
	}
	for k, i := range checkIdx {
		b := t.binds[i]
		for _, d := range devs {
			if len(d.unread) > 0 {
				return undeliverablef("substrate device %s: its spelling %s, so %s is not judged against it", d.path, d.unread[0], b.Source), nil
			}
		}
		if len(srcs[k].unread) > 0 {
			return undeliverablef("%s: its spelling %s, so what it names is not judged against %s", b.Source, srcs[k].unread[0], substrate), nil
		}
	}
	return nil, nil
}

// identity is an entry's identity on the host — the device and inode
// on the unix rows, the volume and file index on windows — which
// every spelling of one entry shares: a bind mount's, a firmlink's,
// a junction's, a case variant's, a symlink's. Containment and
// overlap are judged on it, never on spelling alone: a canonical
// spelling unifies symlinks and nothing else, and a bind mount has
// no canonical spelling at all.
type identity struct{ dev, ino uint64 }

// lineage is one spelling of an entry with the identities of the
// entry and of every directory above it along that spelling, the
// entry's own first: what a rule over a directory reaches.
type lineage struct {
	path string
	ids  []identity
}

// lineageOf reads the lineage of the canonical path p: the identity
// of each entry from p up to the root of its tree (the platform's
// identityOf), the walk ending where a directory is its own parent.
func lineageOf(p string) (lineage, error) {
	l := lineage{path: p}
	for {
		id, err := identityOf(p)
		if err != nil {
			return lineage{}, err
		}
		l.ids = append(l.ids, id)
		if parent := filepath.Dir(p); parent == p {
			return l, nil
		}
		p = filepath.Dir(p)
	}
}

// entry is a host entry as a path rule reaches it: one lineage for
// each spelling under which the entry, or what lies beneath it, can
// be named — the entry's canonical path; its origin's spellings,
// where a mount grafts a subtree of one filesystem onto another path
// (a bind mount of a directory) or a firmlink does, so that a rule
// over the origin's ancestor reaches the entry too; and, where the
// mounts beneath count, the spellings of every mount beneath it, a
// rule over a directory reaching every mount beneath. The first
// lineage is the entry's own canonical spelling.
type entry []lineage

// hostEntry reads the entry of the canonical path p, with the mounts
// beneath it where beneath is set — a grant's (which a rule covers
// whole) or a tree's when checking that no submount exposes the
// platform's execution substrate; omitted when judging whether a grant
// writes the tree's own entry.
// A spelling the caller cannot read — an origin's, a mount's beneath
// — is unread where a directory the caller owns bars it: the
// payload, running as the caller, may open that directory from
// within a grant, so what the spelling names is unjudged, which a
// judgement that finds nothing else must refuse. One barred by
// another's directory, or naming nothing, is left out: the payload
// cannot reach it either.
func hostEntry(m *mounts, p string, beneath bool) (e entry, unread []string, err error) {
	if e, unread, err = spellingsOf(m, p); err != nil {
		return nil, nil, err
	}
	if beneath {
		for _, mb := range m.beneath(p) {
			spellings := append([]string{mb.point}, mb.origins...)
			if mb.err != nil {
				if barred(mb.point, mb.err) {
					unread = append(unread, unreadable(mb.point, mb.err))
				}
				spellings = nil
			}
			for _, s := range spellings {
				l, err := lineageOf(s)
				if err != nil {
					if barred(s, err) {
						unread = append(unread, unreadable(s, err))
					}
					continue
				}
				e = append(e, l)
			}
		}
	}
	slices.Sort(unread)
	return e, unread, nil
}

// unreadable spells an unread spelling with why it is: "<path>
// cannot be read (<reason>)".
func unreadable(s string, err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Sprintf("%s cannot be read (%v)", s, err)
}

// errUntriggered is an automount point not yet triggered: what a
// lookup there would mount is the map's to say, and the resolution
// fires none, so the entry is unjudged.
const errUntriggered Error = "an automount not yet triggered, which the resolution does not fire"

// mountBeneath is a mount beneath a directory: its mount point and
// the spellings its origin has, or the failure to read them.
type mountBeneath struct {
	point   string
	origins []string
	err     error
}

// spellingsOf reads the lineages of the canonical path p and of its
// origin spellings, p's own first, p itself readable or the error
// its own; an origin the caller cannot read is unread where a
// directory the caller owns bars it (barred), left out otherwise;
// p an automount point not yet triggered is unread as such.
func spellingsOf(m *mounts, p string) (e entry, unread []string, err error) {
	l, err := lineageOf(p)
	if err != nil {
		return nil, nil, err
	}
	e = entry{l}
	if m.untriggered(p) {
		// Its origins are not asked for: reading them would open the
		// point, which is what fires it.
		return e, []string{unreadable(p, errUntriggered)}, nil
	}
	origins, err := m.origins(p)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range origins {
		l, err := lineageOf(s)
		if err != nil {
			if barred(s, err) {
				unread = append(unread, unreadable(s, err))
			}
			continue
		}
		e = append(e, l)
	}
	return e, unread, nil
}

// barred reports whether the spelling s, unreadable for err, is
// barred by a directory the caller owns — the deepest one on the way
// that can still be reached, which the payload, running as the
// caller, could open — rather than naming nothing or lying behind a
// directory another user closed, which stays closed to the payload.
// A failure of another kind, on the spelling or on the way to it, is
// a spelling that cannot be judged.
func barred(s string, err error) bool {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENAMETOOLONG):
		return false
	case !errors.Is(err, fs.ErrPermission):
		return true
	}
	// The walk starts at the spelling's root: "/", or the volume a
	// platform spells.
	dir := filepath.VolumeName(s) + string(filepath.Separator)
	for _, seg := range strings.Split(strings.TrimPrefix(s, dir), string(filepath.Separator)) {
		next := filepath.Join(dir, seg)
		if _, err := os.Lstat(next); err != nil {
			if !errors.Is(err, fs.ErrPermission) {
				return true
			}
			break
		}
		dir = next
	}
	// Ownership is the effective user's: the one permission checks
	// are made for, and the one a change of permissions is allowed
	// to (the platform's ownsEntry).
	owns, err := ownsEntry(dir)
	return err != nil || owns
}

// named is what a stated path names: its entry, and the mounts
// beneath it the caller could not read under any spelling.
type named struct {
	entry  entry
	unread []string
}

// within reports whether the canonical path p lies strictly beneath
// the canonical directory dir — every path but "/" lies beneath "/".
func within(p, dir string) bool {
	if dir == "/" {
		return p != "/"
	}
	return strings.HasPrefix(p, dir+"/")
}

// relation is how one entry stands to another.
type relation int

const (
	apart       relation = iota
	sameEntry            // one entry
	holdsEntry           // a directory strictly above the other
	withinEntry          // strictly beneath the other
)

// judge reports how e stands to o, and the spellings it found the
// relation through where they are not the entries' own: "" where
// both are, " through <e's> (<o's>)" otherwise.
func (e entry) judge(o entry) (relation, string) {
	for _, l := range e {
		for _, k := range o {
			var rel relation
			switch {
			case l.ids[0] == k.ids[0]:
				rel = sameEntry
			case slices.Contains(k.ids[1:], l.ids[0]):
				rel = holdsEntry
			case slices.Contains(l.ids[1:], k.ids[0]):
				rel = withinEntry
			default:
				continue
			}
			via := ""
			if l.path != e[0].path || k.path != o[0].path {
				via = fmt.Sprintf(" through %s (%s)", l.path, k.path)
			}
			return rel, via
		}
	}
	return apart, ""
}

type grantPlacement struct {
	bind         bind
	missing      bool
	ancestorPath string
	missingRel   string
	stageRel     string
	stageDir     bool
}

// resolveGrant validates one stated path and computes its bind and
// tree-target placement.
func resolveGrant(root, p, explicitTarget, what string) (grantPlacement, os.FileInfo, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return grantPlacement{}, nil, undeliverablef("%s %q is not a clean absolute path", what, p)
	}
	hostFI, err := os.Stat(p)
	if err != nil {
		return grantPlacement{}, nil, undeliverableCause(err, "%s %s: %v", what, p, err)
	}
	// A file granted under a Root with another name on the host could
	// be the tree's own file under that name — a hard link into the
	// tree, which no path can see — so a file grant has one name.
	if root != "" && !hostFI.IsDir() {
		n, err := fileLinks(p)
		if err != nil {
			return grantPlacement{}, nil, undeliverableCause(err, "%s %s: %v", what, p, err)
		}
		if n > 1 {
			return grantPlacement{}, nil, undeliverablef("%s %s has %d names on the host; a file granted under a Root has one", what, p, n)
		}
	}
	host, err := canonical(p)
	if err != nil {
		return grantPlacement{}, nil, undeliverableCause(err, "%s %s: %v", what, p, err)
	}
	if root == "" || !grantsLandInTree {
		if explicitTarget != "" {
			return grantPlacement{}, nil, undeliverablef("%s %s: target %q requires a pivoted Root", what, p, explicitTarget)
		}
		// A grant lands at its host path: canonical, where the mount
		// table records it; and on a platform where the tree is never
		// presented at "/" and a host path has no spelling inside it,
		// under a Root as well.
		return grantPlacement{bind: bind{Source: p, Host: host, Target: host}}, hostFI, nil
	}
	if explicitTarget != "" {
		if err := checkPlatformGrantTarget(p, explicitTarget); err != nil {
			return grantPlacement{}, nil, err
		}
		dir := root
		segs := strings.Split(strings.TrimPrefix(explicitTarget, "/"), "/")
		for i, seg := range segs {
			next := filepath.Join(dir, seg)
			fi, err := os.Lstat(next)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return grantPlacement{}, nil, undeliverableCause(err, "%s %s (target %s): %v", what, p, explicitTarget, err)
				}
				for _, remSeg := range segs[i:] {
					if len(remSeg) > 255 {
						return grantPlacement{}, nil, undeliverableCause(syscall.ENAMETOOLONG, "%s %s (target %s): %v", what, p, explicitTarget, syscall.ENAMETOOLONG)
					}
				}
				return grantPlacement{
					bind:         bind{Source: p, Host: host, Target: filepath.Join(root, explicitTarget), TreeTarget: explicitTarget},
					missing:      true,
					ancestorPath: dir,
					missingRel:   strings.Join(segs[i:], "/"),
					stageRel:     strings.TrimPrefix(explicitTarget, "/"),
					stageDir:     hostFI.IsDir(),
				}, hostFI, nil
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return grantPlacement{}, nil, undeliverablef("%s %s (target %s) passes through a symlink in the tree (%s)", what, p, explicitTarget, strings.TrimPrefix(next, root))
			}
			if i < len(segs)-1 {
				if !fi.IsDir() {
					return grantPlacement{}, nil, undeliverableCause(syscall.ENOTDIR, "%s %s (target %s) passes through non-directory %s in the tree: %v", what, p, explicitTarget, strings.TrimPrefix(next, root), syscall.ENOTDIR)
				}
				dir = next
				continue
			}
			if fi.IsDir() != hostFI.IsDir() {
				return grantPlacement{}, nil, undeliverablef("%s %s (target %s) is a %s on the host but a %s in the tree", what, p, explicitTarget, kind(hostFI.IsDir()), kind(fi.IsDir()))
			}
		}
		return grantPlacement{
			bind: bind{Source: p, Host: host, Target: filepath.Join(root, explicitTarget), TreeTarget: explicitTarget},
		}, hostFI, nil
	}
	// Every component of the target, walked from the tree down, must
	// be a real entry: a symlink anywhere on the way is a target the
	// bind and the pivoted process would resolve differently.
	dir := root
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		dir = filepath.Join(dir, seg)
		fi, err := os.Lstat(dir)
		if err != nil {
			return grantPlacement{}, nil, undeliverableCause(err, "%s %s has no target in the tree: %v", what, p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return grantPlacement{}, nil, undeliverablef("%s %s passes through a symlink in the tree (%s)", what, p, strings.TrimPrefix(dir, root))
		}
		if dir == filepath.Join(root, p) && fi.IsDir() != hostFI.IsDir() {
			return grantPlacement{}, nil, undeliverablef("%s %s is a %s on the host but a %s in the tree", what, p, kind(hostFI.IsDir()), kind(fi.IsDir()))
		}
	}
	return grantPlacement{
		bind: bind{Source: p, Host: host, Target: filepath.Join(root, p), TreeTarget: p},
	}, hostFI, nil
}

func kind(dir bool) string {
	if dir {
		return "directory"
	}
	return "file"
}
