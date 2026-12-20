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
// and whether it is read-only.
type bind struct {
	Source   string `json:"source"`
	Host     string `json:"host,omitempty"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

func (b bind) hostSource() string {
	if b.Host != "" {
		return b.Host
	}
	return b.Source
}

// treeWorld is the platform-neutral resolution of a spec's world: the
// canonical root where one is stated, the entrypoint resolved inside
// the tree as a tree-absolute path (the stated path otherwise), and
// the binds — each grant and the rendezvous directory at the
// canonical target it lands on. A platform's row maps it to its
// mechanism: a pivot and binds, an allowlist at host paths.
type treeWorld struct {
	root     string
	specRoot string
	exec     string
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
	// mounts, treeUnread, sources, and targets retain the mount
	// snapshot and resolved host/tree entries (parallel to binds)
	// computed by resolveTree so platform substrate checks reuse one
	// mount reading and positive overlap diagnoses precede fallback
	// unread refusals.
	mounts     *mounts
	treeUnread []string
	sources    []named
	targets    []named
}

// hostNameMax is the longest hostname a row presents: the Linux
// kernel's (__NEW_UTS_LEN), which the darwin and windows rows,
// presenting none, never reach.
const hostNameMax = 64

// checkSpelling holds the spec's paths and hostname to their forms
// before any row reads them: absolute paths — tree-absolute under a
// Root, spelled from the tree's root with forward slashes on every
// platform; the host's own otherwise — and a hostname within the
// length a row could present.
func checkSpelling(spec Spec) error {
	undeliverable := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrUndeliverable}, a...)...)
	}
	abs := filepath.IsAbs
	if spec.Root != "" {
		abs = path.IsAbs
	}
	if !abs(spec.Exec) {
		return undeliverable("exec %q is not an absolute path", spec.Exec)
	}
	if spec.WorkDir != "" && !abs(spec.WorkDir) {
		return undeliverable("workdir %q is not an absolute path", spec.WorkDir)
	}
	if len(spec.Hostname) > hostNameMax {
		return undeliverable("hostname %q is longer than %d bytes", spec.Hostname, hostNameMax)
	}
	return nil
}

// resolveWorldTree is the resolution every row begins with: the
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
// Under a Root: the Root is a directory, canonicalized (the
// platform's canonical: every link the kernel resolves, resolved); the
// entrypoint and the working directory resolve inside the tree as a
// file and a directory, links chased as the platform's process will
// chase them (resolveInTree), the entrypoint then held to checkEntry
// at its host path; where grants land in the tree (grantsLandInTree),
// each grant and the rendezvous directory exist on the host and in
// the tree as the same kind of entry, reached through no symlink at
// any component — a bind would follow a symlink into the host view
// and the rooted process into the tree, so the grant would land
// where the process cannot see it. Without a Root, or where grants
// land on the host under one, the entrypoint is held to checkEntry
// as stated, and grants need only exist on the host, their targets
// the canonical host paths — the mount table records canonical
// mount points, and a read-only remount must find its own bind
// there. Grants may not overlap one
// another or the rendezvous directory. A failure is ErrUndeliverable:
// the host cannot do what was asked. The spelling and length checks
// of the entrypoint, the working directory and the hostname, and the
// row's own refusals, are the caller's, before this.
func resolveTree(spec Spec, checkEntry func(hostPath string) error) (treeWorld, error) {
	undeliverable := func(format string, a ...any) (treeWorld, error) {
		return treeWorld{}, fmt.Errorf("%w: "+format, append([]any{ErrUndeliverable}, a...)...)
	}
	t := treeWorld{exec: spec.Exec, hostCmd: spec.Exec, hostWorkDir: spec.WorkDir, runtime: -1}
	var root string
	if spec.Root == "" {
		if err := checkEntry(spec.Exec); err != nil {
			return undeliverable("exec %s: %v", spec.Exec, err)
		}
	} else {
		var err error
		root, err = canonical(spec.Root)
		if err != nil {
			return undeliverable("root %s: %v", spec.Root, err)
		}
		fi, err := os.Stat(root)
		if err != nil {
			return undeliverable("root %s: %v", spec.Root, err)
		}
		if !fi.IsDir() {
			return undeliverable("root %s is not a directory", spec.Root)
		}
		fi, resolved, err := resolveInTree(root, spec.Exec)
		if err != nil {
			return undeliverable("exec %s is not in the tree: %v", spec.Exec, err)
		}
		if fi.IsDir() {
			return undeliverable("exec %s is a directory in the tree", spec.Exec)
		}
		if err := checkEntry(filepath.Join(root, resolved)); err != nil {
			return undeliverable("exec %s: %v", spec.Exec, err)
		}
		t.root = root
		t.specRoot = spec.Root
		t.exec = resolved
		t.hostCmd = filepath.Join(root, resolved)
		t.hostWorkDir = root
		if spec.WorkDir != "" {
			// The directory delivered is the one resolved, never the
			// stated spelling joined to the tree: ".." in the stated
			// path is clamped at the tree by the resolution and would
			// climb out of it by the join.
			fi, wd, err := resolveInTree(root, spec.WorkDir)
			if err != nil {
				return undeliverable("workdir %s is not in the tree: %v", spec.WorkDir, err)
			}
			if !fi.IsDir() {
				return undeliverable("workdir %s is not a directory in the tree", spec.WorkDir)
			}
			t.hostWorkDir = filepath.Join(root, wd)
		}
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
	type stated struct{ path, what, host string }
	var paths []stated
	for _, g := range spec.PathGrants {
		paths = append(paths, stated{path: g.Path, what: "grant"})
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
			return undeliverable("the host's mounts: %v", err)
		}
	}
	hosts := map[string]named{}
	for _, p := range paths {
		if p.host == "" {
			continue
		}
		e, unread, err := hostEntry(m, p.host, true)
		if err != nil {
			return undeliverable("%s %s: %v", p.what, p.path, err)
		}
		if len(e) == 0 {
			return undeliverable("%s %s: cannot be read", p.what, p.path)
		}
		hosts[p.path] = named{e, unread}
	}
	if root != "" && len(paths) > 0 {
		tree, treeUnread, err := hostEntry(m, root, false)
		if err != nil {
			return undeliverable("root %s: %v", spec.Root, err)
		}
		t.specRoot = spec.Root
		t.treeUnread = treeUnread
		for _, p := range paths {
			h, ok := hosts[p.path]
			if !ok {
				continue
			}
			switch rel, via := h.entry.judge(tree); rel {
			case sameEntry:
				return undeliverable("%s %s is the tree %s%s", p.what, p.path, spec.Root, via)
			case withinEntry:
				return undeliverable("%s %s lies within the tree %s%s", p.what, p.path, spec.Root, via)
			case holdsEntry:
				return undeliverable("%s %s holds the tree %s%s", p.what, p.path, spec.Root, via)
			}
		}
	}
	var binds []bind
	for _, g := range spec.PathGrants {
		b, err := resolveGrant(root, g.Path, "grant")
		if err != nil {
			return treeWorld{}, err
		}
		b.ReadOnly = g.Access == ReadOnly
		binds = append(binds, b)
	}
	if spec.RuntimeDir != "" {
		b, err := resolveGrant(root, spec.RuntimeDir, "runtime dir")
		if err != nil {
			return treeWorld{}, err
		}
		fi, err := os.Stat(spec.RuntimeDir)
		if err != nil {
			return undeliverable("runtime dir %s: %v", spec.RuntimeDir, err)
		}
		if !fi.IsDir() {
			return undeliverable("runtime dir %s is not a directory", spec.RuntimeDir)
		}
		t.runtime = len(binds)
		binds = append(binds, b)
	}
	// Overlap is judged by identity on the host entries and on the
	// entries they land on, where two stated spellings of one
	// directory — or a symlink into another grant's subtree — meet:
	// two intents over one host entry have no single delivery under
	// an allowlist, which unites their rights on the one inode, and
	// two over one entry of the tree none under binds.
	type placed struct {
		bind           bind
		source, target named
	}
	var placements []placed
	for i, b := range binds {
		what := "grant"
		if i == t.runtime {
			what = "runtime dir"
		}
		p := placed{bind: b}
		var ok bool
		if p.source, ok = hosts[b.Source]; !ok {
			return undeliverable("%s %s: cannot be read", what, b.Source)
		}
		p.target = p.source
		if root != "" && grantsLandInTree {
			e, unread, err := hostEntry(m, b.Target, true)
			if err != nil {
				return undeliverable("%s %s: %v", what, b.Source, err)
			}
			p.target = named{e, unread}
		}
		placements = append(placements, p)
	}
	for i, a := range placements {
		for _, b := range placements[i+1:] {
			if rel, via := a.source.entry.judge(b.source.entry); rel != apart {
				return undeliverable("grants %s and %s overlap%s", a.bind.Source, b.bind.Source, via)
			}
			if rel, via := a.target.entry.judge(b.target.entry); rel != apart {
				return undeliverable("grants %s and %s overlap in the tree%s", a.bind.Source, b.bind.Source, via)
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
				return fmt.Errorf("%w: %s %s: its spelling %s, so what it names is not judged against the tree", ErrUndeliverable, what(i), b.Source, t.sources[i].unread[0])
			}
			if len(t.treeUnread) > 0 {
				return fmt.Errorf("%w: root %s: its spelling %s, so %s %s is not judged against it", ErrUndeliverable, t.specRoot, t.treeUnread[0], what(i), b.Source)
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
					return fmt.Errorf("%w: %s %s: its spelling %s, so what it names is not judged against %s %s", ErrUndeliverable, what(n.own), t.binds[n.own].Source, n.where.unread[0], what(n.other), t.binds[n.other].Source)
				}
			}
		}
	}
	for i, b := range t.binds {
		if i < len(t.sources) && len(t.sources[i].unread) > 0 {
			return fmt.Errorf("%w: %s %s: its spelling %s, so what it names is not judged", ErrUndeliverable, what(i), b.Source, t.sources[i].unread[0])
		}
		if i < len(t.targets) && len(t.targets[i].unread) > 0 {
			return fmt.Errorf("%w: %s %s: its spelling %s, so what it names in the tree is not judged", ErrUndeliverable, what(i), b.Source, t.targets[i].unread[0])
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
			return nil, nil, fmt.Errorf("%w: substrate device %s: %v", ErrUndeliverable, p, err)
		}
		devPaths = append(devPaths, devCanon{stated: p, canon: cp})
	}
	if len(devPaths) == 0 {
		return nil, m, nil
	}
	if m == nil {
		var err error
		if m, err = readMounts(); err != nil {
			return nil, nil, fmt.Errorf("%w: the host's mounts: %v", ErrUndeliverable, err)
		}
	}
	devs := make([]subDev, 0, len(devPaths))
	for _, d := range devPaths {
		e, devUnread, err := hostEntry(m, d.canon, false)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: substrate device %s: %v", ErrUndeliverable, d.stated, err)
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
		return nil, fmt.Errorf("%w: root %s: %v", ErrUndeliverable, specRoot, err)
	}
	for _, d := range devs {
		if rel, via := rootEnt.judge(d.ent); rel != apart {
			return nil, fmt.Errorf("%w: root %s overlaps %s %s%s", ErrUndeliverable, specRoot, substrate, d.path, via)
		}
	}
	for _, d := range devs {
		if len(d.unread) > 0 {
			return fmt.Errorf("%w: substrate device %s: its spelling %s, so root %s is not judged against it", ErrUndeliverable, d.path, d.unread[0], specRoot), nil
		}
	}
	if len(rootUnread) > 0 {
		return fmt.Errorf("%w: root %s: its spelling %s, so what it names is not judged against %s", ErrUndeliverable, specRoot, rootUnread[0], substrate), nil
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
			return nil, fmt.Errorf("%w: %s: %v", ErrUndeliverable, b.Source, err)
		}
		e, unread, err := hostEntry(m, cp, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrUndeliverable, b.Source, err)
		}
		srcs[k] = named{entry: e, unread: unread}
	}
	for k, i := range checkIdx {
		b := t.binds[i]
		for _, d := range devs {
			if rel, via := srcs[k].entry.judge(d.ent); rel != apart {
				return nil, fmt.Errorf("%w: %s%s overlaps %s %s%s", ErrUndeliverable, prefix, b.Source, substrate, d.path, via)
			}
		}
	}
	for k, i := range checkIdx {
		b := t.binds[i]
		for _, d := range devs {
			if len(d.unread) > 0 {
				return fmt.Errorf("%w: substrate device %s: its spelling %s, so %s is not judged against it", ErrUndeliverable, d.path, d.unread[0], b.Source), nil
			}
		}
		if len(srcs[k].unread) > 0 {
			return fmt.Errorf("%w: %s: its spelling %s, so what it names is not judged against %s", ErrUndeliverable, b.Source, srcs[k].unread[0], substrate), nil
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

// resolveGrant validates one stated path and computes its bind.
func resolveGrant(root, p, what string) (bind, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return bind{}, fmt.Errorf("%w: %s %q is not a clean absolute path", ErrUndeliverable, what, p)
	}
	hostFI, err := os.Stat(p)
	if err != nil {
		return bind{}, fmt.Errorf("%w: %s %s: %v", ErrUndeliverable, what, p, err)
	}
	// A file granted under a Root with another name on the host could
	// be the tree's own file under that name — a hard link into the
	// tree, which no path can see — so a file grant has one name.
	if root != "" && !hostFI.IsDir() {
		n, err := fileLinks(p)
		if err != nil {
			return bind{}, fmt.Errorf("%w: %s %s: %v", ErrUndeliverable, what, p, err)
		}
		if n > 1 {
			return bind{}, fmt.Errorf("%w: %s %s has %d names on the host; a file granted under a Root has one", ErrUndeliverable, what, p, n)
		}
	}
	host, err := canonical(p)
	if err != nil {
		return bind{}, fmt.Errorf("%w: %s %s: %v", ErrUndeliverable, what, p, err)
	}
	if root == "" || !grantsLandInTree {
		// A grant lands at its host path: canonical, where the mount
		// table records it; and on a platform where the tree is never
		// presented at "/" and a host path has no spelling inside it,
		// under a Root as well.
		return bind{Source: p, Host: host, Target: host}, nil
	}
	// Every component of the target, walked from the tree down, must
	// be a real entry: a symlink anywhere on the way is a target the
	// bind and the pivoted process would resolve differently.
	dir := root
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		dir = filepath.Join(dir, seg)
		fi, err := os.Lstat(dir)
		if err != nil {
			return bind{}, fmt.Errorf("%w: %s %s has no target in the tree: %v", ErrUndeliverable, what, p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return bind{}, fmt.Errorf("%w: %s %s passes through a symlink in the tree (%s)", ErrUndeliverable, what, p, strings.TrimPrefix(dir, root))
		}
		if dir == filepath.Join(root, p) && fi.IsDir() != hostFI.IsDir() {
			return bind{}, fmt.Errorf("%w: %s %s is a %s on the host but a %s in the tree", ErrUndeliverable, what, p, kind(hostFI.IsDir()), kind(fi.IsDir()))
		}
	}
	return bind{Source: p, Host: host, Target: filepath.Join(root, p)}, nil
}

func kind(dir bool) string {
	if dir {
		return "directory"
	}
	return "file"
}
