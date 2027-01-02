//go:build linux

package nslinux

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// PrivatizeMounts recursively marks the mount tree private, so mounts
// and unmounts made here stop propagating to the host. Kernel
// preconditions: a mount namespace owned by (or nested under) a user
// namespace the caller holds CAP_SYS_ADMIN in. Required before
// PivotRoot: pivoting away from a shared root fails with EINVAL.
func PrivatizeMounts() error {
	if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("privatize mounts: %w", err)
	}
	return nil
}

// LinuxDevices returns the five standard pseudo-devices exposed as
// Linux's minimal execution substrate on the Strong and OS rows.
func LinuxDevices() [5]string {
	return [...]string{"null", "zero", "full", "random", "urandom"}
}

// StageTarget names one missing mountpoint stub for StageRoot to
// synthesize inside the staged tmpfs view of root: a clean relative
// forward-slash path beneath root (never "proc", "dev", or beneath
// either) and whether the stub is a directory (0o755) or an empty file
// (0o444).
type StageTarget struct {
	Rel string `json:"rel"`
	Dir bool   `json:"dir,omitempty"`
}

type stageNode struct {
	isTarget  bool
	targetDir bool
	children  map[string]*stageNode
}

type diskEntryKind uint8

const (
	entryBindFile diskEntryKind = iota
	entryBindDir
	entrySymlink
)

type diskEntry struct {
	name       string
	kind       diskEntryKind
	linkTarget string
}

type expandedDir struct {
	rel          string
	srcFD        int
	diskEntries  []diskEntry
	expandedSubs []*expandedDir
	synthetic    map[string]*stageNode
}

// StageRoot overmounts root with a private in-memory tmpfs carrying
// binds of root's original entries (recursively expanding only
// existing ancestor directories of targets via O_NOFOLLOW directory
// descriptors, recreating symlinks verbatim, and skipping any
// pre-existing top-level proc/dev entries), synthesized skeleton
// ancestor directories and missing target mountpoint stubs for targets,
// plus fresh /proc and /dev mountpoint directories, for subsequent
// read-only namespace remount via RemountHostReadOnly after PivotRoot,
// without writing a single byte to root on disk. Fails closed if any
// path in targets or any synthetic intermediate directory exists or
// races into existence on disk. Kernel preconditions: CAP_SYS_ADMIN in
// the owning user namespace, private mount propagation, and root is a
// canonical directory whose /proc and /dev (if present) are real
// directories.
func StageRoot(root string, targets []StageTarget) error {
	trieRoot, err := buildStageTrie(targets)
	if err != nil {
		return err
	}
	srcRootFD, err := openPinnedDirRDONLY(root)
	if err != nil {
		return fmt.Errorf("stage root: open %s: %w", root, err)
	}
	openFDs := []int{srcRootFD}
	defer func() {
		for _, fd := range openFDs {
			_ = unix.Close(fd)
		}
	}()

	plan, err := inspectExpandedDir(srcRootFD, "", trieRoot, &openFDs)
	if err != nil {
		return err
	}

	if err := unix.Mount("tmpfs", fmt.Sprintf("/proc/self/fd/%d", srcRootFD), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=4m,mode=0755"); err != nil {
		return fmt.Errorf("stage root: tmpfs %s: %w", root, err)
	}
	dstRootFD, err := openPinnedDirRDONLY(root)
	if err != nil {
		return fmt.Errorf("stage root: open staged %s: %w", root, err)
	}
	defer unix.Close(dstRootFD)

	if err := materializeExpanded(plan, dstRootFD); err != nil {
		return err
	}
	if err := unix.Mkdirat(dstRootFD, "proc", 0o555); err != nil {
		return fmt.Errorf("stage root: mkdir proc: %w", err)
	}
	if err := unix.Mkdirat(dstRootFD, "dev", 0o755); err != nil {
		return fmt.Errorf("stage root: mkdir dev: %w", err)
	}
	return nil
}

func buildStageTrie(targets []StageTarget) (*stageNode, error) {
	root := &stageNode{}
	for _, tgt := range targets {
		if tgt.Rel == "" || strings.ContainsRune(tgt.Rel, 0) || strings.HasPrefix(tgt.Rel, "/") {
			return nil, fmt.Errorf("stage root: invalid target %q", tgt.Rel)
		}
		segs := strings.Split(tgt.Rel, "/")
		if segs[0] == "proc" || segs[0] == "dev" {
			return nil, fmt.Errorf("stage root: target %q overlaps substrate /%s", tgt.Rel, segs[0])
		}
		cur := root
		for i, seg := range segs {
			if seg == "" || seg == "." || seg == ".." {
				return nil, fmt.Errorf("stage root: unclean target %q", tgt.Rel)
			}
			if len(seg) > 255 {
				return nil, fmt.Errorf("stage root: target %q: %w", tgt.Rel, unix.ENAMETOOLONG)
			}
			if cur.isTarget {
				return nil, fmt.Errorf("stage root: overlapping target %q", tgt.Rel)
			}
			if cur.children == nil {
				cur.children = make(map[string]*stageNode)
			}
			child, exists := cur.children[seg]
			if i == len(segs)-1 {
				if exists {
					return nil, fmt.Errorf("stage root: overlapping target %q", tgt.Rel)
				}
				cur.children[seg] = &stageNode{isTarget: true, targetDir: tgt.Dir}
				continue
			}
			if !exists {
				child = &stageNode{}
				cur.children[seg] = child
			}
			cur = child
		}
	}
	return root, nil
}

func joinRel(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func sortedNodeKeys(m map[string]*stageNode) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func inspectExpandedDir(srcFD int, rel string, node *stageNode, openFDs *[]int) (*expandedDir, error) {
	ed := &expandedDir{rel: rel, srcFD: srcFD}
	var expandedSet map[string]bool
	if len(node.children) > 0 {
		ed.synthetic = make(map[string]*stageNode)
		expandedSet = make(map[string]bool)
		for _, childName := range sortedNodeKeys(node.children) {
			childNode := node.children[childName]
			childRel := joinRel(rel, childName)
			if childNode.isTarget {
				ed.synthetic[childName] = childNode
				continue
			}
			childFD, err := unix.Openat(srcFD, childName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			switch {
			case err == nil:
				*openFDs = append(*openFDs, childFD)
				expandedSet[childName] = true
				subPlan, err := inspectExpandedDir(childFD, childRel, childNode, openFDs)
				if err != nil {
					return nil, err
				}
				ed.expandedSubs = append(ed.expandedSubs, subPlan)
			case errors.Is(err, unix.ENOENT):
				ed.synthetic[childName] = childNode
			default:
				return nil, fmt.Errorf("stage root: open %s: %w", childRel, err)
			}
		}
	}

	names, err := readDirNames(srcFD, rel)
	if err != nil {
		return nil, fmt.Errorf("stage root: readdir %s: %w", rel, err)
	}
	for _, entName := range names {
		if rel == "" && (entName == "proc" || entName == "dev") {
			continue
		}
		entRel := joinRel(rel, entName)
		if _, isSynth := ed.synthetic[entName]; isSynth {
			return nil, fmt.Errorf("stage root: %s exists on disk", entRel)
		}
		if expandedSet[entName] {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(srcFD, entName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, fmt.Errorf("stage root: lstat %s: %w", entRel, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			lt, err := readlinkAt(srcFD, entName)
			if err != nil {
				return nil, fmt.Errorf("stage root: readlink %s: %w", entRel, err)
			}
			ed.diskEntries = append(ed.diskEntries, diskEntry{name: entName, kind: entrySymlink, linkTarget: lt})
		case unix.S_IFDIR:
			ed.diskEntries = append(ed.diskEntries, diskEntry{name: entName, kind: entryBindDir})
		default:
			ed.diskEntries = append(ed.diskEntries, diskEntry{name: entName, kind: entryBindFile})
		}
	}

	for _, synthName := range sortedNodeKeys(ed.synthetic) {
		var st unix.Stat_t
		err := unix.Fstatat(srcFD, synthName, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return nil, fmt.Errorf("stage root: %s raced into existence", joinRel(rel, synthName))
		}
		if !errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("stage root: stat %s: %w", joinRel(rel, synthName), err)
		}
	}
	return ed, nil
}

func readDirNames(dirFD int, rel string) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), rel)
	ents, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(ents))
	for i, ent := range ents {
		names[i] = ent.Name()
	}
	slices.Sort(names)
	return names, nil
}

func readlinkAt(dirFD int, name string) (string, error) {
	for size := 128; ; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dirFD, name, buf)
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
	}
}

func createEmptyFileAt(dirFD int, name string, mode uint32) error {
	fd, err := unix.Openat(dirFD, name, unix.O_CREAT|unix.O_WRONLY|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func openNoFollowAt(dirFD int, name string) (fd int, isDir bool, err error) {
	fd, err = unix.Openat(dirFD, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, false, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		_ = unix.Close(fd)
		return -1, false, unix.ELOOP
	}
	return fd, st.Mode&unix.S_IFMT == unix.S_IFDIR, nil
}

func openPinnedAt(dirFD int, name string, wantDir bool) (int, error) {
	fd, isDir, err := openNoFollowAt(dirFD, name)
	if err != nil {
		return -1, err
	}
	if isDir != wantDir {
		_ = unix.Close(fd)
		if wantDir {
			return -1, unix.ENOTDIR
		}
		return -1, unix.EISDIR
	}
	return fd, nil
}

func validRelSegments(rel string) ([]string, bool) {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.HasPrefix(rel, "/") {
		return nil, false
	}
	segs := strings.Split(rel, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return nil, false
		}
	}
	return segs, true
}

func openPinnedRel(baseFD int, rel string) (fd int, isDir bool, err error) {
	segs, ok := validRelSegments(rel)
	if !ok {
		return -1, false, unix.EINVAL
	}
	curFD := baseFD
	for i, seg := range segs {
		nextFD, nextIsDir, err := openNoFollowAt(curFD, seg)
		if curFD != baseFD {
			_ = unix.Close(curFD)
		}
		if err != nil {
			return -1, false, err
		}
		if i < len(segs)-1 && !nextIsDir {
			_ = unix.Close(nextFD)
			return -1, false, unix.ENOTDIR
		}
		curFD = nextFD
		isDir = nextIsDir
	}
	return curFD, isDir, nil
}

func openPinnedAbs(absPath string) (fd int, isDir bool, err error) {
	if absPath == "" || !strings.HasPrefix(absPath, "/") || strings.ContainsRune(absPath, 0) {
		return -1, false, unix.EINVAL
	}
	slashFD, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, err
	}
	if absPath == "/" {
		return slashFD, true, nil
	}
	defer unix.Close(slashFD)
	return openPinnedRel(slashFD, strings.TrimPrefix(absPath, "/"))
}

func openPinnedDirRDONLY(absPath string) (int, error) {
	pfd, isDir, err := openPinnedAbs(absPath)
	if err != nil {
		return -1, err
	}
	defer unix.Close(pfd)
	if !isDir {
		return -1, unix.ENOTDIR
	}
	return unix.Open(fmt.Sprintf("/proc/self/fd/%d", pfd), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

func bindPinnedFDs(srcFD, dstFD int, recursive bool) error {
	var flags uintptr = unix.MS_BIND
	if recursive {
		flags |= unix.MS_REC
	}
	src := fmt.Sprintf("/proc/self/fd/%d", srcFD)
	dst := fmt.Sprintf("/proc/self/fd/%d", dstFD)
	return unix.Mount(src, dst, "", flags, "")
}

func bindPinnedAt(srcDirFD int, srcName string, dstDirFD int, dstName string, wantDir bool) error {
	srcFD, err := openPinnedAt(srcDirFD, srcName, wantDir)
	if err != nil {
		return err
	}
	defer unix.Close(srcFD)
	dstFD, err := openPinnedAt(dstDirFD, dstName, wantDir)
	if err != nil {
		return err
	}
	defer unix.Close(dstFD)
	return bindPinnedFDs(srcFD, dstFD, wantDir)
}

func materializeExpanded(ed *expandedDir, dstDirFD int) error {
	for _, de := range ed.diskEntries {
		entRel := joinRel(ed.rel, de.name)
		switch de.kind {
		case entrySymlink:
			if err := unix.Symlinkat(de.linkTarget, dstDirFD, de.name); err != nil {
				return fmt.Errorf("stage root: symlink %s: %w", entRel, err)
			}
		case entryBindDir:
			if err := unix.Mkdirat(dstDirFD, de.name, 0o755); err != nil {
				return fmt.Errorf("stage root: mkdir %s: %w", entRel, err)
			}
			if err := bindPinnedAt(ed.srcFD, de.name, dstDirFD, de.name, true); err != nil {
				return fmt.Errorf("stage root: bind %s: %w", entRel, err)
			}
		case entryBindFile:
			if err := createEmptyFileAt(dstDirFD, de.name, 0o444); err != nil {
				return fmt.Errorf("stage root: create %s: %w", entRel, err)
			}
			if err := bindPinnedAt(ed.srcFD, de.name, dstDirFD, de.name, false); err != nil {
				return fmt.Errorf("stage root: bind %s: %w", entRel, err)
			}
		}
	}
	for _, sub := range ed.expandedSubs {
		subName := path.Base(sub.rel)
		if err := unix.Mkdirat(dstDirFD, subName, 0o755); err != nil {
			return fmt.Errorf("stage root: mkdir %s: %w", sub.rel, err)
		}
		subDstFD, err := unix.Openat(dstDirFD, subName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("stage root: open staged %s: %w", sub.rel, err)
		}
		err = materializeExpanded(sub, subDstFD)
		_ = unix.Close(subDstFD)
		if err != nil {
			return err
		}
	}
	for _, synthName := range sortedNodeKeys(ed.synthetic) {
		if err := materializeSynthetic(dstDirFD, synthName, joinRel(ed.rel, synthName), ed.synthetic[synthName]); err != nil {
			return err
		}
	}
	return nil
}

func materializeSynthetic(dstDirFD int, name, rel string, node *stageNode) error {
	if node.isTarget {
		if node.targetDir {
			if err := unix.Mkdirat(dstDirFD, name, 0o755); err != nil {
				return fmt.Errorf("stage root: mkdir target %s: %w", rel, err)
			}
			return nil
		}
		if err := createEmptyFileAt(dstDirFD, name, 0o444); err != nil {
			return fmt.Errorf("stage root: create target %s: %w", rel, err)
		}
		return nil
	}
	if err := unix.Mkdirat(dstDirFD, name, 0o755); err != nil {
		return fmt.Errorf("stage root: mkdir synthetic %s: %w", rel, err)
	}
	subDstFD, err := unix.Openat(dstDirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("stage root: open synthetic %s: %w", rel, err)
	}
	for _, childName := range sortedNodeKeys(node.children) {
		if err := materializeSynthetic(subDstFD, childName, joinRel(rel, childName), node.children[childName]); err != nil {
			_ = unix.Close(subDstFD)
			return err
		}
	}
	return unix.Close(subDstFD)
}

// MountSubstrate mounts the Linux execution substrate inside root:
// a read-only tmpfs at <root>/dev carrying bind-mounts of LinuxDevices
// (/dev/{null,zero,full,random,urandom}) and a read-only PID-namespace
// procfs at <root>/proc. Device descriptors are opened before /dev is
// overmounted and bound via /proc/self/fd while host /proc is still
// visible, so root == "/" and root != "/" execute the same code path.
// Writes nothing to root on disk. Kernel preconditions: CAP_SYS_ADMIN
// in the owning user namespace, fresh PID namespace, private mount
// propagation, and existing /proc and /dev directories in root.
func MountSubstrate(root string) error {
	devs := LinuxDevices()
	var fds [len(devs)]int
	for i := range fds {
		fds[i] = -1
	}
	defer func() {
		for _, fd := range fds {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
		}
	}()
	for i, name := range devs {
		fd, err := unix.Open("/dev/"+name, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("substrate: open /dev/%s: %w", name, err)
		}
		fds[i] = fd
	}

	devDir := filepath.Join(root, "dev")
	if err := unix.Mount("tmpfs", devDir, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "size=64k,mode=0755"); err != nil {
		return fmt.Errorf("substrate: mount /dev tmpfs: %w", err)
	}
	for i, name := range devs {
		dst := filepath.Join(devDir, name)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o444)
		if err != nil {
			return fmt.Errorf("substrate: create /dev/%s: %w", name, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("substrate: close /dev/%s: %w", name, err)
		}
		src := fmt.Sprintf("/proc/self/fd/%d", fds[i])
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("substrate: bind /dev/%s: %w", name, err)
		}
		_ = unix.Close(fds[i])
		fds[i] = -1
		locked, err := lockedMountFlags(dst)
		if err != nil {
			return fmt.Errorf("substrate: flags /dev/%s: %w", name, err)
		}
		flags := unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NOEXEC | locked
		if err := unix.Mount("", dst, "", uintptr(flags), ""); err != nil {
			return fmt.Errorf("substrate: remount /dev/%s read-only: %w", name, err)
		}
	}
	if err := unix.Mount("", devDir, "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("substrate: remount /dev read-only: %w", err)
	}
	procDir := filepath.Join(root, "proc")
	if err := unix.Mount("proc", procDir, "proc", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("substrate: mount /proc: %w", err)
	}
	return nil
}

// OpenDetachedWrite opens path for writing through a temporary file
// self-bind that is detached immediately before returning. Holding the
// writable descriptor on the detached mount leaves zero active writers
// on path's parent mount in this namespace, so a subsequent per-mount
// MS_RDONLY remount (such as /sys/fs/cgroup during RemountHostReadOnly)
// does not fail with EBUSY while the caller still writes to the file
// before exec. Kernel preconditions: private mount propagation and
// CAP_SYS_ADMIN in the owning user namespace.
func OpenDetachedWrite(path string) (*os.File, error) {
	if err := unix.Mount(path, path, "", unix.MS_BIND, ""); err != nil {
		return nil, err
	}
	f, openErr := os.OpenFile(path, os.O_WRONLY, 0)
	if uerr := unix.Unmount(path, unix.MNT_DETACH); uerr != nil {
		if f != nil {
			_ = f.Close()
		}
		if openErr != nil {
			return nil, openErr
		}
		return nil, uerr
	}
	if openErr != nil {
		return nil, openErr
	}
	return f, nil
}

// BindMountNoFollowInRoot bind-mounts canonical srcPath onto relTarget
// beneath canonical root without following symlinks at any path
// component of srcPath, root, or relTarget, pinning both endpoints as
// verified O_PATH descriptors before invoking mount(2) through
// /proc/self/fd. Directories are bound recursively (MS_BIND|MS_REC) and
// non-directories non-recursively (MS_BIND); a directory/non-directory
// mismatch between source and target fails closed with EISDIR or
// ENOTDIR. Kernel preconditions: CAP_SYS_ADMIN in the mount namespace's
// owning user namespace and host /proc visible at /proc.
func BindMountNoFollowInRoot(srcPath, root, relTarget string) error {
	targetDesc := strings.TrimRight(root, "/") + "/" + relTarget
	rootFD, rootIsDir, err := openPinnedAbs(root)
	if err != nil {
		return fmt.Errorf("bind %s -> %s: %w", srcPath, targetDesc, err)
	}
	if !rootIsDir {
		_ = unix.Close(rootFD)
		return fmt.Errorf("bind %s -> %s: %w", srcPath, targetDesc, unix.ENOTDIR)
	}
	dstFD, dstIsDir, err := openPinnedRel(rootFD, relTarget)
	_ = unix.Close(rootFD)
	if err != nil {
		return fmt.Errorf("bind %s -> %s: %w", srcPath, targetDesc, err)
	}
	defer unix.Close(dstFD)

	srcFD, srcIsDir, err := openPinnedAbs(srcPath)
	if err != nil {
		return fmt.Errorf("bind %s -> %s: %w", srcPath, targetDesc, err)
	}
	defer unix.Close(srcFD)

	if srcIsDir != dstIsDir {
		mismatch := unix.EISDIR
		if dstIsDir {
			mismatch = unix.ENOTDIR
		}
		return fmt.Errorf("bind %s -> %s: %w", srcPath, targetDesc, mismatch)
	}
	if err := bindPinnedFDs(srcFD, dstFD, srcIsDir); err != nil {
		return fmt.Errorf("bind %s -> %s: %w", srcPath, targetDesc, err)
	}
	return nil
}

// PivotRoot makes newRoot the mount namespace's root filesystem and
// detaches the old root, leaving no path back to the host tree, and
// writes nothing into newRoot: pivot_root accepts the new root as its
// own put-old location, stacking the old root on top of it, and a
// lazy unmount from that stacked mount then peels the old root away.
// A read-only tree — a shared, content-addressed image export — is
// therefore a valid new root. Kernel preconditions: CAP_SYS_ADMIN in
// the owning user namespace; the current root must not be MS_SHARED
// (see PrivatizeMounts); newRoot is made a mount point here via a
// self-bind, as pivot_root requires.
func PivotRoot(newRoot string) error {
	if err := unix.Mount(newRoot, newRoot, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("pivot_root: self-bind %s: %w", newRoot, err)
	}
	// The old root is held by descriptor: after the pivot it is
	// reachable only as the mount stacked on the new root, and the
	// descriptor is how this process steps onto it to detach it.
	oldRoot, err := unix.Open("/", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("pivot_root: open old root: %w", err)
	}
	defer unix.Close(oldRoot)

	if err := unix.Chdir(newRoot); err != nil {
		return fmt.Errorf("pivot_root: chdir %s: %w", newRoot, err)
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root %s: %w", newRoot, err)
	}
	if err := unix.Fchdir(oldRoot); err != nil {
		return fmt.Errorf("pivot_root: step onto old root: %w", err)
	}
	// Belt and braces over the documented precondition: the tree is
	// private, so the detach cannot propagate; marking the old root
	// slave keeps that true even for a caller that skipped
	// PrivatizeMounts.
	if err := unix.Mount("", ".", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("pivot_root: isolate old root: %w", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("pivot_root: detach old root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("pivot_root: chdir /: %w", err)
	}
	return nil
}

// RemountHostReadOnly walks the private mount namespace shallowest-first
// from "/" and remounts every reachable mount read-only and nodev
// (repeating each mount's locked flags), verifying that every canonical
// path in writableTargets and readOnlyTargets is an active mount point
// listed at that path and skipping the active mount and descendants of
// each path in writableTargets, /proc and /dev (which MountSubstrate
// owns), covered mounts, untriggered autofs stubs, and mounts
// unreachable behind a directory owned by another user. Kernel
// preconditions: private mount propagation, CAP_SYS_ADMIN in the owning
// user namespace, and each path in writableTargets and readOnlyTargets
// already bound as its own mount point in the current root view.
func RemountHostReadOnly(writableTargets, readOnlyTargets []string, mountinfo string) error {
	info, err := os.ReadFile(mountinfo)
	if err != nil {
		return fmt.Errorf("read-only host: %w", err)
	}
	targets, err := hostReadOnlyMounts(info, writableTargets, readOnlyTargets, MountID, statUID, os.Geteuid())
	if err != nil {
		return err
	}
	for _, mp := range targets {
		if err := remountReadOnly(mp); err != nil {
			return err
		}
	}
	return nil
}

func statUID(path string) (uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return st.Uid, nil
}

func hostReadOnlyMounts(
	mountinfo []byte,
	writableTargets, readOnlyTargets []string,
	mountID func(string) (int, error),
	statUID func(string) (uint32, error),
	euid int,
) ([]string, error) {
	m := NewMounts(ParseMountinfo(mountinfo), mountID)
	keepWritable := make(map[int]bool)
	for _, wt := range writableTargets {
		clean := filepath.Clean(wt)
		top, err := m.At(clean)
		if err != nil {
			return nil, fmt.Errorf("read-only host: writable bind %s: %w", clean, err)
		}
		if top.Point != clean {
			return nil, fmt.Errorf("read-only host: writable bind %s is not listed at that path (active mount %s)", clean, top.Point)
		}
		m.walkSubtree(*top, func(r Mount) bool {
			if keepWritable[r.ID] {
				return false
			}
			keepWritable[r.ID] = true
			return true
		})
	}
	checkedRO := make([]string, 0, len(readOnlyTargets))
	for _, rt := range readOnlyTargets {
		clean := filepath.Clean(rt)
		top, err := m.At(clean)
		if err != nil {
			return nil, fmt.Errorf("read-only %s: %w", clean, err)
		}
		if top.Point != clean {
			return nil, fmt.Errorf("read-only %s: the bind is not listed at that path (active mount %s)", clean, top.Point)
		}
		if keepWritable[top.ID] {
			return nil, fmt.Errorf("read-only %s: overlaps writable bind", clean)
		}
		checkedRO = append(checkedRO, clean)
	}
	rootMount, err := m.At("/")
	if err != nil {
		return nil, fmt.Errorf("read-only host: root mount: %w", err)
	}
	var (
		out       []string
		remounted = make(map[string]bool)
		walkErr   error
	)
	m.walkSubtree(*rootMount, func(r Mount) bool {
		if walkErr != nil || keepWritable[r.ID] {
			return false
		}
		if isSubstratePath(r.Point) {
			return true
		}
		at, err := m.At(r.Point)
		if err != nil {
			if !skipUnreachableMount(r.Point, err, statUID, euid) {
				walkErr = fmt.Errorf("read-only host: %s: %w", r.Point, err)
				return false
			}
			return true
		}
		if at.ID == r.ID && r.Type != "autofs" {
			out = append(out, r.Point)
			remounted[r.Point] = true
		}
		return true
	})
	if walkErr != nil {
		return nil, walkErr
	}
	for _, ro := range checkedRO {
		if !remounted[ro] {
			return nil, fmt.Errorf("read-only %s: active mount not remounted under /", ro)
		}
	}
	return out, nil
}

func isSubstratePath(p string) bool {
	return p == "/proc" || beneathPath(p, "/proc") || p == "/dev" || beneathPath(p, "/dev")
}

func skipUnreachableMount(point string, err error, statUID func(string) (uint32, error), euid int) bool {
	if isVanishedErr(err) {
		return true
	}
	if !isPermissionErr(err) {
		return false
	}
	dirUID, uidErr := statUID("/")
	if uidErr != nil {
		return false
	}
	dir := "/"
	for _, seg := range strings.Split(strings.TrimPrefix(point, "/"), "/") {
		if seg == "" {
			continue
		}
		next := filepath.Join(dir, seg)
		nextUID, nerr := statUID(next)
		if nerr != nil {
			if isVanishedErr(nerr) {
				return true
			}
			if !isPermissionErr(nerr) {
				return false
			}
			break
		}
		dir = next
		dirUID = nextUID
	}
	return int(dirUID) != euid
}

func isVanishedErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, unix.ENOENT) ||
		errors.Is(err, unix.ENOTDIR) ||
		errors.Is(err, unix.ELOOP) ||
		errors.Is(err, unix.ENAMETOOLONG)
}

func isPermissionErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)
}

// remountReadOnly remounts one existing mount read-only and nodev,
// repeating its locked flags.
func remountReadOnly(mountpoint string) error {
	locked, err := lockedMountFlags(mountpoint)
	if err != nil {
		return fmt.Errorf("read-only %s: %w", mountpoint, err)
	}
	flags := unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NODEV | locked
	if err := unix.Mount("", mountpoint, "", uintptr(flags), ""); err != nil {
		return fmt.Errorf("read-only %s: remount: %w", mountpoint, err)
	}
	return nil
}

// Mount is one record of a mountinfo listing: the mount's id and its
// parent's (fields 1 and 2), the mounted filesystem's device as
// major:minor (field 3), the root of the mount within that
// filesystem (field 4, "/" for the whole of it, a directory's path
// for a bind of that directory), the mount point (field 5), the
// paths with mountinfo's octal escapes decoded, and the filesystem
// type (the field after the separator).
type Mount struct {
	ID, Parent int
	Dev        string
	Root       string
	Point      string
	Type       string
}

func isMountinfoSpace(r rune) bool {
	return r == ' ' || r == '\t'
}

// ParseMountinfo reads a mountinfo listing's records in their listed
// order — attach order: the namespace list's tail before kernel 6.8,
// the rbtree of unique, monotonic mount ids since — so the last
// record at a path is the mount most recently attached there.
// Records it cannot read are left out.
func ParseMountinfo(mountinfo []byte) []Mount {
	var recs []Mount
	for _, line := range strings.Split(string(mountinfo), "\n") {
		f := strings.FieldsFunc(line, isMountinfoSpace)
		if len(f) < 5 {
			continue
		}
		id, err1 := strconv.Atoi(f[0])
		parent, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		r := Mount{ID: id, Parent: parent, Dev: f[2], Root: unescapeMountinfo(f[3]), Point: unescapeMountinfo(f[4])}
		for i := 6; i+1 < len(f); i++ {
			if f[i] == "-" {
				r.Type = unescapeMountinfo(f[i+1])
				break
			}
		}
		recs = append(recs, r)
	}
	return recs
}

// Mounts is a mountinfo listing read as the mount tree it describes,
// with the kernel's own word on which mount a path reaches (MountID):
// the listing alone cannot tell, a mount moved under another keeping
// its place in it, and a mount mounted over hides what it covers.
type Mounts struct {
	recs    []Mount
	index   map[int]int // mount id to its record
	mountID func(path string) (int, error)
}

// NewMounts reads the listing's records into the tree; mountID
// tells the id of the mount a path reaches (MountID on a live
// host).
func NewMounts(recs []Mount, mountID func(path string) (int, error)) *Mounts {
	m := &Mounts{recs: recs, index: map[int]int{}, mountID: mountID}
	for i, r := range recs {
		m.index[r.ID] = i
	}
	return m
}

// Records lists every record, in listed order.
func (m *Mounts) Records() []Mount { return m.recs }

// At is the mount the path p reaches, as the kernel reports it; the
// error says where p cannot be read, or where the kernel names a
// mount the listing lacks (one attached since the listing was read,
// which is ErrUnlisted).
func (m *Mounts) At(p string) (*Mount, error) {
	id, err := m.mountID(p)
	if err != nil {
		return nil, err
	}
	i, ok := m.index[id]
	if !ok {
		return nil, &os.PathError{Op: "mount", Path: p, Err: ErrUnlisted}
	}
	return &m.recs[i], nil
}

// Error is a constant sentinel error returned by nslinux.
type Error string

func (e Error) Error() string { return string(e) }

// ErrUnlisted is the kernel naming, for a path, a mount the listing
// read for the resolution lacks.
const ErrUnlisted Error = "reaches a mount not in the listing"

// Beneath lists the mounts strictly beneath the canonical directory
// dir that their own mount points reach — a mount covered by another
// is not among them, no path reaching it — and, apart, those whose
// mount points could not be read, which may reach their mounts.
func (m *Mounts) Beneath(dir string) (visible, unread []Mount) {
	for _, r := range m.recs {
		if !beneathPath(r.Point, dir) {
			continue
		}
		at, err := m.At(r.Point)
		if err != nil {
			unread = append(unread, r)
			continue
		}
		if at.ID == r.ID {
			visible = append(visible, r)
		}
	}
	return visible, unread
}

// Covers reports whether the path p, spelled through the mount o
// (p at or beneath o's point), reaches another mount instead: one
// covering o itself — a mount stacked on o, or one hanging from a
// member A of o's ancestor chain at or above the point of the next
// member below A, which cannot have been there before that member
// was attached beneath it (it would hang beneath the newcomer) and
// so lies over it, where one strictly inside that member's region
// is hidden by it instead — or a listed mount descending from o by
// parent ids whose point lies on the way from o's point to p, p
// itself included. Parent ids are the kernel's own word on where a
// mount hangs, moves included, so no path need be walked.
func (m *Mounts) Covers(o Mount, p string) bool {
	below := map[int]Mount{}
	seen := map[int]bool{o.ID: true}
	for r := o; ; {
		i, ok := m.index[r.Parent]
		if !ok || seen[r.Parent] {
			break
		}
		seen[r.Parent] = true
		below[r.Parent] = r
		r = m.recs[i]
	}
	for _, c := range m.recs {
		if seen[c.ID] {
			continue
		}
		if c.Parent == o.ID {
			if c.Point == o.Point {
				return true // stacked on o
			}
			if (c.Point == p || beneathPath(p, c.Point)) && beneathPath(c.Point, o.Point) {
				return true // beneath o, on the way
			}
			continue
		}
		if b, ok := below[c.Parent]; ok && (c.Point == b.Point || beneathPath(b.Point, c.Point)) {
			return true // over a member of o's chain
		}
		if (c.Point == p || beneathPath(p, c.Point)) && beneathPath(c.Point, o.Point) && m.descends(c, o.ID) {
			return true // beneath o, on the way
		}
	}
	return false
}

// descends reports whether r lies under the mount with id ancestor
// in the tree by parent ids.
func (m *Mounts) descends(r Mount, ancestor int) bool {
	for steps := 0; steps < len(m.recs); steps++ {
		if r.ID == ancestor {
			return true
		}
		if r.Parent == r.ID {
			return false
		}
		i, ok := m.index[r.Parent]
		if !ok {
			return false
		}
		r = m.recs[i]
	}
	return r.ID == ancestor
}

// walkSubtree traverses top and its descendants by parent id in
// shallowest-first order, calling visit for each mount; returning false
// from visit prunes that mount's descendants.
func (m *Mounts) walkSubtree(top Mount, visit func(Mount) bool) {
	children := make(map[int][]Mount, len(m.recs))
	for _, r := range m.recs {
		children[r.Parent] = append(children[r.Parent], r)
	}
	seen := map[int]bool{top.ID: true}
	queue := []Mount{top}
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		if !visit(r) {
			continue
		}
		for _, c := range children[r.ID] {
			if !seen[c.ID] {
				seen[c.ID] = true
				queue = append(queue, c)
			}
		}
	}
}

// beneathPath reports whether the canonical path p lies strictly
// beneath the canonical directory dir — every path but "/" lies
// beneath "/".
func beneathPath(p, dir string) bool {
	if dir == "/" {
		return p != "/"
	}
	return strings.HasPrefix(p, dir+"/")
}

// MountID is the id, as mountinfo lists it, of the mount the path
// reaches: statx's mount id where the kernel reports one (5.8), the
// mount id in the fdinfo of a path descriptor otherwise. Neither
// triggers an automount at the path: statx honours AT_NO_AUTOMOUNT
// only when asked (stat always passes it), and a path descriptor
// carries no intent to open.
func MountID(path string) (int, error) {
	var stx unix.Statx_t
	err := unix.Statx(unix.AT_FDCWD, path, unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &stx)
	if err == nil && stx.Mask&unix.STATX_MNT_ID != 0 {
		return int(stx.Mnt_id), nil
	}
	if err != nil && !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) {
		return 0, &os.PathError{Op: "statx", Path: path, Err: err}
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd)
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(info), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, fmt.Errorf("%s: no mount id in its fdinfo", path)
}

// unescapeMountinfo decodes mountinfo's octal escapes (\040 for a
// space, \011 for a tab, \012 for a newline, \134 for a backslash).
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// lockedMountFlags returns the mount flags a read-only remount of
// path must repeat inside a user namespace: the kernel locks a
// mount's nosuid/nodev/noexec and atime attributes when the namespace
// cannot see their origin, and a remount that drops a locked flag
// fails with EPERM. Reading them from statfs keeps the remount
// faithful to whatever the host mounted. A strictatime mount needs
// no repeating: since kernel 3.17 a remount naming no atime flag
// preserves the existing atime mode.
func lockedMountFlags(path string) (uintptr, error) {
	var sfs unix.Statfs_t
	if err := unix.Statfs(path, &sfs); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	return lockedFlags(int64(sfs.Flags)), nil
}

// stNosymfollow is Linux's ST_NOSYMFOLLOW statfs flag (0x2000),
// omitted from golang.org/x/sys/unix; a mount carrying MNT_NOSYMFOLLOW
// locks that attribute across user-namespace remounts just like
// nosuid, nodev, and noexec.
const stNosymfollow = 0x2000

// lockedFlags maps the statfs flag word to the mount flags a remount
// must repeat. Split from lockedMountFlags so the mapping is testable
// without a mount namespace.
func lockedFlags(statfsFlags int64) uintptr {
	var flags uintptr
	if statfsFlags&unix.ST_NOSUID != 0 {
		flags |= unix.MS_NOSUID
	}
	if statfsFlags&unix.ST_NODEV != 0 {
		flags |= unix.MS_NODEV
	}
	if statfsFlags&unix.ST_NOEXEC != 0 {
		flags |= unix.MS_NOEXEC
	}
	if statfsFlags&unix.ST_NOATIME != 0 {
		flags |= unix.MS_NOATIME
	}
	if statfsFlags&unix.ST_NODIRATIME != 0 {
		flags |= unix.MS_NODIRATIME
	}
	if statfsFlags&unix.ST_RELATIME != 0 {
		flags |= unix.MS_RELATIME
	}
	if statfsFlags&stNosymfollow != 0 {
		flags |= unix.MS_NOSYMFOLLOW
	}
	return flags
}
