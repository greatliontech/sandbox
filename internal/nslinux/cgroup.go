//go:build linux

package nslinux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// SystemdUnitProps holds the systemd unit properties governing whether
// child cgroups with memory/pids controllers may be placed safely inside
// an enclosing .scope or .service unit without violating systemd's
// single-writer rule or triggering unit-wide OOMPolicy=stop/kill terminations.
type SystemdUnitProps struct {
	Delegate            string
	DelegateControllers string
	OOMPolicy           string
}

// Hierarchy locates the cgroup v2 unified hierarchy. The zero value
// is unusable; use DefaultHierarchy for the live kernel interface.
// Tests point the three paths at fixture trees, which is what keeps
// every cgroup verb unit-testable without namespaces or privilege.
type Hierarchy struct {
	Root           string // cgroup2 mount point
	ProcMounts     string // mount table, normally /proc/mounts
	ProcSelfCgroup string // own membership, normally /proc/self/cgroup
	ProcSwaps      string // the swap table, normally /proc/swaps; empty means that
	// QuerySystemdUnit overrides the live systemctl property lookup in
	// tests using systemd-shaped fixture paths (.slice/.scope/.service).
	QuerySystemdUnit func(ctx context.Context, userManager bool, unit string) (SystemdUnitProps, error)
}

// DefaultHierarchy returns the live kernel interface paths.
func DefaultHierarchy() *Hierarchy {
	return &Hierarchy{
		Root:           "/sys/fs/cgroup",
		ProcMounts:     "/proc/mounts",
		ProcSelfCgroup: "/proc/self/cgroup",
		ProcSwaps:      "/proc/swaps",
	}
}

// SwapPossible reports whether this kernel can hold swap at all: the
// swap table (/proc/swaps) exists exactly on kernels built with swap
// support, whether or not any swap is active now — a fact that does
// not change under a running caller, unlike the swap in use. A table
// that cannot be examined for any reason but absence is read as
// possible.
func (h *Hierarchy) SwapPossible() bool {
	p := h.ProcSwaps
	if p == "" {
		p = "/proc/swaps"
	}
	_, err := os.Stat(p)
	return !errors.Is(err, fs.ErrNotExist)
}

// root returns Root in canonical form, so path comparison and the
// ancestry walk are insensitive to how the caller spelled it.
func (h *Hierarchy) root() string {
	return filepath.Clean(h.Root)
}

// Mounted reports whether a cgroup2 filesystem is mounted at Root.
func (h *Hierarchy) Mounted() (bool, error) {
	data, err := os.ReadFile(h.ProcMounts)
	if err != nil {
		return false, fmt.Errorf("cgroup: read mounts: %w", err)
	}
	return mountsHaveCgroup2(data, h.root()), nil
}

// mountsHaveCgroup2 reports whether the mount table lists a cgroup2
// filesystem at root.
func mountsHaveCgroup2(procMounts []byte, root string) bool {
	for line := range bytes.Lines(procMounts) {
		f := strings.Fields(string(line))
		if len(f) >= 3 && f[2] == "cgroup2" && f[1] == root {
			return true
		}
	}
	return false
}

// SelfDir returns the calling process's own cgroup directory.
func (h *Hierarchy) SelfDir() (string, error) {
	data, err := os.ReadFile(h.ProcSelfCgroup)
	if err != nil {
		return "", fmt.Errorf("cgroup: read self membership: %w", err)
	}
	rel, err := parseSelfCgroup(data)
	if err != nil {
		return "", err
	}
	return filepath.Join(h.root(), rel), nil
}

// parseSelfCgroup extracts the v2 path ("0::<path>") from a
// /proc/<pid>/cgroup listing; v1 controller lines are ignored.
// Paths outside the mounted cgroup namespace root (e.g. "0::/../sibling"
// written by the kernel when a task's cgroup lies outside its cgroupns)
// wrap ErrNoAncestryBase so callers fall back cleanly to rlimits.
func parseSelfCgroup(data []byte) (string, error) {
	for line := range bytes.Lines(data) {
		if rest, ok := strings.CutPrefix(strings.TrimRight(string(line), "\r\n"), "0::"); ok {
			if !validCgroupRelPath(rest) {
				return "", fmt.Errorf("cgroup: v2 membership %q lies outside hierarchy root: %w", rest, ErrNoAncestryBase)
			}
			return rest, nil
		}
	}
	return "", errors.New("cgroup: no v2 entry in cgroup membership")
}

func validCgroupRelPath(rel string) bool {
	if !strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return false
	}
	if rel == "/" {
		return true
	}
	for _, seg := range strings.Split(rel[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// withinOrEqual reports whether path is base or a descendant beneath base
// on a strict "/" segment boundary.
func withinOrEqual(path, base string) bool {
	if path == base {
		return true
	}
	if base == "/" {
		return strings.HasPrefix(path, "/")
	}
	return strings.HasPrefix(path, base+"/")
}

// relWithin returns path relative to base ("" when path == base, otherwise
// without leading "/"), or false when path is outside base.
func relWithin(base, path string) (string, bool) {
	if path == base {
		return "", true
	}
	if base == "/" {
		return strings.CutPrefix(path, "/")
	}
	return strings.CutPrefix(path, base+"/")
}

// Create makes a fresh cgroup named name with the named controllers
// enabled for it in its parent's subtree_control; see CreateContext.
func (h *Hierarchy) Create(name string, controllers []string) (*Cgroup, error) {
	return h.CreateContext(context.Background(), name, controllers)
}

// CreateContext makes a fresh cgroup named name with the named controllers
// enabled for it in its parent's subtree_control. The parent is
// found by walking from the caller's own cgroup upward to Root,
// taking the first directory that accepts both the creation and the
// controllers: placement is governed by the kernel's delegation
// boundary — only a directory on self's ancestry can receive this
// process's children, so no other candidate is considered no matter
// how writable — and the kernel's no-internal-process rule means a
// directory holding member processes (typically self's own leaf)
// refuses domain controllers, sending the walk one level up. A
// candidate where name already exists refuses outright rather than
// walking on: a stale twin from a crashed run must surface, never be
// shadowed. Controllers enabled in the parent stay enabled after
// Delete — withdrawal would race sibling cgroups. Note the walk can
// (and by the no-internal-process rule usually must) place the new
// cgroup outside the caller's own leaf, so a supervisor killing the
// caller's cgroup does not reach it — the caller's kill path owns
// that tie. The enabled set always includes a domain controller
// (withDomain): a thread-capable set alone would turn the parent
// into a thread root whose children can host no process.
func (h *Hierarchy) CreateContext(ctx context.Context, name string, controllers []string) (*Cgroup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	controllers = withDomain(controllers)
	self, err := h.SelfDir()
	if err != nil {
		return nil, err
	}
	root := h.root()
	// A process vacate moved into a supervisor leaf is still the
	// delegated cgroup's tenant: its cgroups are the leaf's siblings,
	// never its children. Guard self != root so a Root directory named
	// ".supervisor" never steps outside Root.
	if self != root && filepath.Base(self) == supervisorLeaf {
		self = filepath.Dir(self)
	}
	ceiling, err := h.placementCeiling(ctx, root, self, controllers)
	if err != nil {
		return nil, fmt.Errorf("cgroup: create %s: %w", name, err)
	}
	var firstErr error
	for dir := self; withinOrEqual(dir, ceiling); dir = filepath.Dir(dir) {
		child := filepath.Join(dir, name)
		err := os.Mkdir(child, 0o755)
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("cgroup: create %s: %w", child, err)
		}
		if err == nil {
			cerr := enableControllers(ctx, dir, controllers)
			if cerr == nil {
				return &Cgroup{Dir: child}, nil
			}
			// A directory we cannot even abandon cleanly is a real
			// anomaly, not a candidate to walk past.
			if rerr := os.Remove(child); rerr != nil {
				return nil, fmt.Errorf("cgroup: abandon %s: %w", child, errors.Join(cerr, rerr))
			}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("cgroup: create %s: %w", name, ctx.Err())
			}
			err = cerr
		}
		if firstErr == nil {
			firstErr = err
		}
		if dir == ceiling {
			break
		}
	}
	return nil, fmt.Errorf("cgroup: create %s: %w: %w", name, ErrNoAncestryBase, firstErr)
}

// placementCeiling determines the highest ancestor directory on self's
// path (within root) in which CreateContext may place a child cgroup.
//
// In a non-systemd hierarchy (no .slice, .scope, or .service path
// segments), the ceiling is root itself.
//
// In a systemd-managed hierarchy, systemd owns all .slice directories
// and the user@<uid>.service manager unit; payload processes may place
// sub-cgroups only inside their innermost enclosing .scope or .service
// unit, and only when systemd actually delegated the required
// controllers to that unit without OOMPolicy=stop or OOMPolicy=kill.
// Under systemd --user, undelegated scopes (such as tmux-spawn-*.scope
// or terminal scopes) are still filesystem-writable by the user's UID
// yet carry Delegate=no and OOMPolicy=stop: placing a memory-bounded
// child cgroup inside them propagates child oom_kill events to the
// unit's memory.events and causes systemd --user to kill the entire
// caller unit.
func (h *Hierarchy) placementCeiling(ctx context.Context, root, self string, controllers []string) (string, error) {
	rel, ok := relWithin(root, self)
	if !ok {
		return "", fmt.Errorf("%w: cgroup %s lies outside hierarchy root %s", ErrNoAncestryBase, self, root)
	}
	if rel == "" {
		return root, nil
	}
	segs := strings.Split(rel, "/")
	hasSystemd := false
	unitIdx := -1
	for i := len(segs) - 1; i >= 0; i-- {
		seg := segs[i]
		if isSystemdSlice(seg) || isSystemdUnit(seg) {
			hasSystemd = true
		}
		if unitIdx < 0 && isSystemdUnit(seg) {
			unitIdx = i
		}
	}
	if !hasSystemd {
		return root, nil
	}
	if unitIdx < 0 {
		return "", fmt.Errorf("%w: cgroup %s lies directly in a systemd slice", ErrNoAncestryBase, self)
	}
	unit := unescapeSystemdUnit(segs[unitIdx])
	if isUserManagerUnit(unit) {
		return "", fmt.Errorf("%w: cgroup %s is the systemd user manager %s itself", ErrNoAncestryBase, self, unit)
	}
	userManager := slices.ContainsFunc(segs[:unitIdx], func(seg string) bool {
		return isUserManagerUnit(unescapeSystemdUnit(seg))
	})
	unitDir := filepath.Join(append([]string{root}, segs[:unitIdx+1]...)...)

	query := h.QuerySystemdUnit
	if query == nil {
		query = querySystemdUnitCached
	}
	props, err := query(ctx, userManager, unit)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("%w: systemd unit %s delegation check failed: %v", ErrNoAncestryBase, unit, err)
	}
	if !systemdPropsAllow(props, unit, controllers) {
		return "", fmt.Errorf("%w: systemd unit %s is not safely delegated (Delegate=%q OOMPolicy=%q DelegateControllers=%q)", ErrNoAncestryBase, unit, props.Delegate, props.OOMPolicy, props.DelegateControllers)
	}
	return unitDir, nil
}

// unescapeSystemdUnit reverses systemd's cg_escape, which prepends a
// single '_' to cgroup directory names that begin with '_', '.', digits,
// or cgroupfs knob names.
func unescapeSystemdUnit(seg string) string {
	return strings.TrimPrefix(seg, "_")
}

func isSystemdSlice(seg string) bool {
	return strings.HasSuffix(seg, ".slice")
}

func isSystemdUnit(seg string) bool {
	return strings.HasSuffix(seg, ".scope") || strings.HasSuffix(seg, ".service")
}

func isUserManagerUnit(seg string) bool {
	rest, ok := strings.CutPrefix(seg, "user@")
	if !ok {
		return false
	}
	rest, ok = strings.CutSuffix(rest, ".service")
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

func systemdPropsAllow(p SystemdUnitProps, unit string, controllers []string) bool {
	if p.Delegate != "yes" {
		return false
	}
	switch p.OOMPolicy {
	case "continue":
	case "":
		// systemd < 253 had no OOMPolicy property on .scope units and
		// never stopped scopes on child memcg OOM kills; .service units
		// have carried OOMPolicy since systemd 243 and must report
		// "continue" explicitly.
		if !strings.HasSuffix(unit, ".scope") {
			return false
		}
	default:
		return false
	}
	if dc := strings.Fields(p.DelegateControllers); len(dc) > 0 {
		for _, c := range controllers {
			if !slices.Contains(dc, c) {
				return false
			}
		}
	}
	return true
}

type unitCacheKey struct {
	userManager bool
	unit        string
}

type unitCacheCall struct {
	done  chan struct{}
	props SystemdUnitProps
	ok    bool
}

var (
	systemdUnitMu       sync.Mutex
	systemdUnitCache    = map[unitCacheKey]SystemdUnitProps{}
	systemdUnitInflight = map[unitCacheKey]*unitCacheCall{}
)

func querySystemdUnitCached(ctx context.Context, userManager bool, unit string) (SystemdUnitProps, error) {
	key := unitCacheKey{userManager: userManager, unit: unit}
	for {
		if err := ctx.Err(); err != nil {
			return SystemdUnitProps{}, err
		}
		systemdUnitMu.Lock()
		if props, ok := systemdUnitCache[key]; ok {
			systemdUnitMu.Unlock()
			return props, nil
		}
		if call, ok := systemdUnitInflight[key]; ok {
			systemdUnitMu.Unlock()
			select {
			case <-call.done:
				if call.ok {
					return call.props, nil
				}
				continue
			case <-ctx.Done():
				return SystemdUnitProps{}, ctx.Err()
			}
		}
		call := &unitCacheCall{done: make(chan struct{})}
		systemdUnitInflight[key] = call
		systemdUnitMu.Unlock()

		completed := false
		defer func() {
			if !completed {
				systemdUnitMu.Lock()
				delete(systemdUnitInflight, key)
				close(call.done)
				systemdUnitMu.Unlock()
			}
		}()

		props, err := querySystemdUnitLive(ctx, userManager, unit)
		cancelled := ctx.Err() != nil

		systemdUnitMu.Lock()
		delete(systemdUnitInflight, key)
		if !cancelled && err == nil {
			systemdUnitCache[key] = props
			call.props = props
			call.ok = true
		}
		close(call.done)
		completed = true
		systemdUnitMu.Unlock()

		if cancelled {
			return SystemdUnitProps{}, ctx.Err()
		}
		if err != nil {
			return SystemdUnitProps{}, err
		}
		return props, nil
	}
}

func querySystemdUnitLive(ctx context.Context, userManager bool, unit string) (SystemdUnitProps, error) {
	var args []string
	if userManager {
		args = append(args, "--user")
	}
	args = append(args, "--no-ask-password", "show", "--property=Delegate,DelegateControllers,OOMPolicy", "--", unit)
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if stderr := strings.TrimSpace(string(ee.Stderr)); stderr != "" {
				return SystemdUnitProps{}, fmt.Errorf("%w: %s", err, stderr)
			}
		}
		return SystemdUnitProps{}, err
	}
	return parseSystemdShow(out), nil
}

func parseSystemdShow(out []byte) SystemdUnitProps {
	var p SystemdUnitProps
	for line := range bytes.Lines(out) {
		k, v, ok := strings.Cut(strings.TrimRight(string(line), "\r\n"), "=")
		if !ok {
			continue
		}
		switch k {
		case "Delegate":
			p.Delegate = v
		case "DelegateControllers":
			p.DelegateControllers = v
		case "OOMPolicy":
			p.OOMPolicy = v
		}
	}
	return p
}

// ErrNoAncestryBase marks Create's ordinary refusal — every
// directory on self's cgroup ancestry declined the creation or the
// controllers — as distinct from an anomaly (membership unreadable,
// an abandoned directory irremovable), so a caller can fall back to
// another accounting without matching error text.
const ErrNoAncestryBase Error = "no directory on self's ancestry accepts it"

// isDomainController reports whether c is a cgroup v2 controller that
// makes a cgroup a domain; the others (cpu, cpuset, pids) are
// thread-capable. A parent whose subtree_control names thread-capable
// controllers only becomes an implicit thread root, after which its
// children are domain-invalid and can host no process, and no domain
// controller can be enabled there again — so a request naming no
// domain controller is completed with memory before the write. The
// parent then accounts memory for every child it has, permanently:
// the cost of keeping it a domain.
func isDomainController(c string) bool {
	switch c {
	case "memory", "io", "hugetlb", "rdma", "misc":
		return true
	default:
		return false
	}
}

// withDomain returns controllers with memory added when none of them
// is a domain controller.
func withDomain(controllers []string) []string {
	for _, c := range controllers {
		if isDomainController(c) {
			return controllers
		}
	}
	return append([]string{"memory"}, controllers...)
}

const (
	maxEnableControllersRetries = 50
	maxVacateAttempts           = 100
)

func sleepContext(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// enableControllers ensures each named controller is listed in dir's
// cgroup.subtree_control, enabling the missing ones in one write.
// One write, deliberately: enabling only thread-capable controllers
// (pids, cpu) first would make dir an implicit thread root, after
// which the kernel refuses every domain controller (memory) with
// EOPNOTSUPP. Already-enabled controllers need no write, so a base
// whose subtree_control is not writable still serves when its state
// is already right. A refusal with EBUSY — dir holds member
// processes, which cgroup v2 forbids beside child controllers —
// vacates dir into its supervisor leaf and retries boundedly while
// honoring ctx so a sibling process forking or exiting mid-vacate
// settles instead of causing a spurious fallback: the delegation
// pattern for a cgroup that holds its own delegatee (a systemd scope,
// a container's namespace root).
func enableControllers(ctx context.Context, dir string, controllers []string) error {
	return enableControllersWith(ctx, dir, controllers, writeExistingFile, vacateContext, sleepContext)
}

func missingControllers(ctlPath string, controllers []string) ([]string, error) {
	data, err := os.ReadFile(ctlPath)
	if err != nil {
		return nil, fmt.Errorf("cgroup: read subtree_control: %w", err)
	}
	enabled := strings.Fields(string(data))
	var missing []string
	for _, c := range controllers {
		if !slices.Contains(enabled, c) {
			missing = append(missing, "+"+c)
		}
	}
	return missing, nil
}

func enableControllersWith(
	ctx context.Context,
	dir string,
	controllers []string,
	writeFn func(path, value string) error,
	vacateFn func(ctx context.Context, dir string) error,
	sleepFn func(ctx context.Context, d time.Duration) error,
) error {
	ctlPath := filepath.Join(dir, "cgroup.subtree_control")
	missing, err := missingControllers(ctlPath, controllers)
	if err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	err = writeFn(ctlPath, strings.Join(missing, " "))
	if errors.Is(err, unix.EBUSY) {
		// Verify every requested controller is actually available in dir
		// before vacating member processes into .supervisor.
		if aerr := checkControllersAvailable(dir, controllers); aerr != nil {
			return fmt.Errorf("cgroup: enable controllers %v in %s: %w", controllers, dir, aerr)
		}
		delay := time.Millisecond
		for attempt := 0; attempt < maxEnableControllersRetries; attempt++ {
			if verr := vacateFn(ctx, dir); verr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return fmt.Errorf("cgroup: enable controllers %v in %s: %w (vacating it: %v)", controllers, dir, err, verr)
			}
			err = writeFn(ctlPath, strings.Join(missing, " "))
			if !errors.Is(err, unix.EBUSY) {
				break
			}
			rem, rerr := missingControllers(ctlPath, controllers)
			if rerr == nil {
				if len(rem) == 0 {
					return nil
				}
				missing = rem
			}
			if attempt+1 < maxEnableControllersRetries {
				if serr := sleepFn(ctx, delay); serr != nil {
					return serr
				}
				if delay < 10*time.Millisecond {
					delay = min(delay*2, 10*time.Millisecond)
				}
			}
		}
	}
	if err != nil {
		return fmt.Errorf("cgroup: enable controllers %v in %s: %w", controllers, dir, err)
	}
	return nil
}

// checkControllersAvailable returns an ENOENT-wrapped error if dir's
// cgroup.controllers file is readable and omits any requested
// controller. If cgroup.controllers cannot be read, it returns nil so
// the caller falls through to the kernel's own refusal.
func checkControllersAvailable(dir string, controllers []string) error {
	availData, err := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		return nil
	}
	avail := strings.Fields(string(availData))
	for _, c := range controllers {
		if !slices.Contains(avail, c) {
			return fmt.Errorf("controller %q unavailable (%w)", c, unix.ENOENT)
		}
	}
	return nil
}

// supervisorLeaf is the child cgroup a vacated cgroup's member
// processes move into.
const supervisorLeaf = ".supervisor"

// vacateContext moves every member process of dir into a leaf child so that
// controllers can be enabled for dir's children. Every member, not
// only this process: a namespace root holds a container's init beside
// us and a delegated scope may hold our parent. Membership is live —
// a member may exit between the listing and its move (ESRCH: gone or
// PF_EXITING on its way through exit_mm before cgroup_exit) and forks
// may arrive — so the listing is re-read until it comes back empty,
// backing off briefly on ESRCH or repeated passes so exiting tasks
// finish leaving the cgroup without tight-spinning out the attempt
// budget. Kernel precondition: write access to dir and the leaf's
// cgroup.procs (the delegation the caller already holds).
func vacateContext(ctx context.Context, dir string) error {
	leaf := filepath.Join(dir, supervisorLeaf)
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", leaf, err)
	}
	return vacateWith(ctx, dir, leaf, procsAt, writeExistingFile, sleepContext)
}

func vacateWith(
	ctx context.Context,
	dir, leaf string,
	procsFn func(dir string) ([]int, error),
	writeFn func(path, value string) error,
	sleepFn func(ctx context.Context, d time.Duration) error,
) error {
	leafProcs := filepath.Join(leaf, "cgroup.procs")
	delay := 500 * time.Microsecond
	for attempt := 0; attempt < maxVacateAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		pids, err := procsFn(dir)
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
		sawESRCH := false
		for _, pid := range pids {
			err := writeFn(leafProcs, strconv.Itoa(pid))
			if errors.Is(err, unix.ESRCH) {
				sawESRCH = true
				continue
			}
			if err != nil {
				return fmt.Errorf("move process %d out of %s: %w", pid, dir, err)
			}
		}
		// Keep the uncontended path zero-sleep when pass 0 moved every
		// listed PID cleanly, and back off only when an exiting task
		// returned ESRCH (PF_EXITING awaiting cgroup_exit) or a later pass
		// still observes stragglers.
		if (sawESRCH || attempt > 0) && attempt+1 < maxVacateAttempts {
			if serr := sleepFn(ctx, delay); serr != nil {
				return serr
			}
			if delay < 10*time.Millisecond {
				delay = min(delay*2, 10*time.Millisecond)
			}
		}
	}
	return fmt.Errorf("%s keeps gaining member processes faster than they can be moved", dir)
}

// defaultFreezeTimeout bounds the whole freeze-completion wait in
// Kill's fallback path — one deadline shared across every subtree
// directory, not per directory. Freezing settles in milliseconds on
// healthy hosts; the bound exists so a kernel that never reports
// frozen surfaces as an error instead of a hang.
const defaultFreezeTimeout = 5 * time.Second

// Cgroup is one created cgroup v2 directory.
type Cgroup struct {
	Dir string
	// FreezeTimeout overrides defaultFreezeTimeout when positive.
	FreezeTimeout time.Duration
}

// OpenFD opens the cgroup directory for CLONE_INTO_CGROUP
// (SysProcAttr.UseCgroupFD/CgroupFD): the child is born inside the
// cgroup, bounded from its first instruction, with no post-start
// migration — rootless setups cannot migrate across the delegation
// boundary anyway. Kernel >= 5.7 (clone3 with CLONE_INTO_CGROUP).
// The caller must keep the *os.File live (runtime.KeepAlive) until
// the child has started — its finalizer would close the fd and let
// the number be reused, cloning the child into an arbitrary cgroup —
// and close it afterwards. The fd is close-on-exec: the sandboxed
// process must not inherit a handle to its own cgroup, which would
// let it rewrite its bounds.
func (c *Cgroup) OpenFD() (*os.File, error) {
	f, err := os.OpenFile(c.Dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("cgroup: open %s: %w", c.Dir, err)
	}
	return f, nil
}

// ErrSwapUnaccounted marks a memory limit the kernel cannot extend
// over swap: the cgroup has no memory.swap.max, which a kernel keeps
// only when it accounts swap (CONFIG_MEMCG_SWAP, swapaccount not
// off). On a kernel that can hold swap at all, such a cgroup bounds
// memory but not the swap the process may spill into, now or once
// swap is turned on — no whole bound at all; on a kernel built
// without swap there is nothing to close.
const ErrSwapUnaccounted Error = "the kernel accounts no swap for this cgroup"

// SetMemoryMax writes the hard memory limit (memory.max, in bytes)
// and closes swap to the cgroup (memory.swap.max 0): a bound on
// memory that left swap open would let a process past it onto the
// disk, so the limit is the whole of what the cgroup may hold. Fails
// when the memory controller is not enabled for this cgroup, and
// with ErrSwapUnaccounted when the kernel keeps no swap knob for it —
// the caller decides by whether the kernel can hold swap at all.
func (c *Cgroup) SetMemoryMax(bytes uint64) error {
	if err := c.setResource("memory.max", strconv.FormatUint(bytes, 10)); err != nil {
		return err
	}
	if err := c.setResource("memory.swap.max", "0"); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %w", ErrSwapUnaccounted, err)
		}
		return err
	}
	return nil
}

// SetPidsMax writes the process-count limit (pids.max). Fails when
// the pids controller is not enabled for this cgroup.
func (c *Cgroup) SetPidsMax(n uint64) error {
	return c.setResource("pids.max", strconv.FormatUint(n, 10))
}

func (c *Cgroup) setResource(name, value string) error {
	if err := writeExistingFile(filepath.Join(c.Dir, name), value); err != nil {
		return fmt.Errorf("cgroup: set %s: %w", name, err)
	}
	return nil
}

// Procs returns the PIDs currently in the cgroup (this directory
// only, not descendants).
func (c *Cgroup) Procs() ([]int, error) {
	return procsAt(c.Dir)
}

func procsAt(dir string) ([]int, error) {
	data, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return nil, fmt.Errorf("cgroup: read procs: %w", err)
	}
	var pids []int
	for _, f := range strings.Fields(string(data)) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			return nil, fmt.Errorf("cgroup: bad pid %q in procs: %w", f, err)
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

// Kill terminates every process in the cgroup's subtree by the
// strongest means the kernel affords: a cgroup.kill write (kernel >=
// 5.14), which the kernel applies atomically to the whole subtree;
// else freeze-then-drain over every subtree directory. Any
// cgroup.kill failure falls back — the fallback covers the same
// subtree — and a fallback failure reports both errors.
func (c *Cgroup) Kill() error {
	killErr := writeExistingFile(filepath.Join(c.Dir, "cgroup.kill"), "1")
	if killErr == nil {
		return nil
	}
	if err := c.freezeKill(); err != nil {
		return errors.Join(fmt.Errorf("cgroup: kill: %w", killErr), err)
	}
	return nil
}

// freezeKill freezes the group (kernel >= 5.2), waits for the freeze
// to complete, SIGKILLs every member across the subtree, and thaws.
// The completed freeze is what makes the drain impossible to outrun
// by forking: the cgroup.freeze write returns before freezing
// finishes, so the member snapshot is taken only after cgroup.events
// reports frozen — from then on no member can clone (or create
// descendant cgroups, so the subtree walked here is stable), SIGKILL
// is deliverable to frozen tasks, and the thaw lets them die. The
// freeze propagates to descendants, and the drain visits every
// descendant directory's procs, matching cgroup.kill's subtree
// coverage. A member already gone (ESRCH) is not an error. A drain
// failure leaves the group frozen: holding a stopped group is
// strictly safer than thawing what could not be killed.
func (c *Cgroup) freezeKill() error {
	freeze := filepath.Join(c.Dir, "cgroup.freeze")
	if err := writeExistingFile(freeze, "1"); err != nil {
		return fmt.Errorf("cgroup: freeze: %w", err)
	}
	timeout := c.FreezeTimeout
	if timeout <= 0 {
		timeout = defaultFreezeTimeout
	}
	deadline := time.Now().Add(timeout)
	if err := waitFrozen(c.Dir, deadline); err != nil {
		return err
	}
	dirs, err := c.subtreeDirs()
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		if dir == c.Dir {
			continue
		}
		if err := waitFrozen(dir, deadline); err != nil {
			return err
		}
	}
	for _, dir := range dirs {
		pids, err := procsAt(dir)
		if err != nil {
			return err
		}
		for _, pid := range pids {
			if err := unix.Kill(pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("cgroup: kill pid %d: %w", pid, err)
			}
		}
	}
	if err := writeExistingFile(freeze, "0"); err != nil {
		return fmt.Errorf("cgroup: thaw: %w", err)
	}
	return nil
}

// subtreeDirs lists the cgroup directory and every descendant
// cgroup directory.
func (c *Cgroup) subtreeDirs() ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(c.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cgroup: walk subtree: %w", err)
	}
	return dirs, nil
}

// waitFrozen polls dir's cgroup.events until it reports "frozen 1",
// bounded by the shared deadline so a kernel that never settles
// surfaces as an error instead of a hang. Zombies do not delay it:
// the group counts as frozen once every live task is.
func waitFrozen(dir string, deadline time.Time) error {
	events := filepath.Join(dir, "cgroup.events")
	for delay := 50 * time.Microsecond; ; {
		data, err := os.ReadFile(events)
		if err != nil {
			return fmt.Errorf("cgroup: read events: %w", err)
		}
		if eventsFrozen(data) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("cgroup: freeze did not complete within the timeout")
		}
		time.Sleep(delay)
		if delay < 10*time.Millisecond {
			delay *= 2
		}
	}
}

// eventsFrozen reports whether a cgroup.events listing carries
// "frozen 1".
func eventsFrozen(data []byte) bool {
	for line := range bytes.Lines(data) {
		f := strings.Fields(string(line))
		if len(f) == 2 && f[0] == "frozen" && f[1] == "1" {
			return true
		}
	}
	return false
}

// Counters are the kernel's own accounting of a cgroup: the peak
// memory use, the processes the memory bound killed (memory.events
// oom_kill), and the forks the process bound refused (pids.events
// max). A counter whose file the cgroup does not carry (a controller
// not enabled for it) reads as zero.
type Counters struct {
	MemoryPeak  uint64
	OOMKills    uint64
	ForksDenied uint64
}

// Counters reads the cgroup's accounting. The directory outlives the
// process until Delete, so the final counts are readable after the
// process has been reaped; a descendant still dying at that moment
// can move the event counters by a little afterwards. memory.peak
// exists since kernel 5.19 — on an older kernel MemoryPeak reads as
// zero, which the caller cannot tell from an unused cgroup.
func (c *Cgroup) Counters() (Counters, error) {
	var ct Counters
	var err error
	if ct.MemoryPeak, err = c.readOptionalUint("memory.peak"); err != nil {
		return ct, err
	}
	if ct.OOMKills, err = c.readOptionalKey("memory.events", "oom_kill"); err != nil {
		return ct, err
	}
	if ct.ForksDenied, err = c.readOptionalKey("pids.events", "max"); err != nil {
		return ct, err
	}
	return ct, nil
}

func (c *Cgroup) readOptionalUint(name string) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(c.Dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("cgroup: read %s: %w", name, err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cgroup: parse %s: %w", name, err)
	}
	return n, nil
}

func (c *Cgroup) readOptionalKey(name, key string) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(c.Dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("cgroup: read %s: %w", name, err)
	}
	for line := range bytes.Lines(data) {
		f := strings.Fields(string(line))
		if len(f) == 2 && f[0] == key {
			n, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("cgroup: parse %s %s: %w", name, key, err)
			}
			return n, nil
		}
	}
	return 0, nil
}

// Delete removes the cgroup directory. The kernel refuses (EBUSY)
// while member processes remain, including unreaped zombies — kill
// and wait first — and, briefly, while it finishes offlining a
// just-emptied cgroup; that transient refusal is retried for up to
// half a second before it is reported.
func (c *Cgroup) Delete() error {
	var err error
	for attempt := 0; attempt < 50; attempt++ {
		err = os.Remove(c.Dir)
		if !errors.Is(err, unix.EBUSY) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("cgroup: delete: %w", err)
	}
	return nil
}

// writeExistingFile writes value to an existing file, never creating
// one: on cgroupfs the file's existence is the kernel saying the
// knob is available, so a missing file must surface as ErrNotExist —
// and the same holds on test fixture trees, which is why every
// resource write goes through here rather than os.WriteFile.
func writeExistingFile(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(value)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
