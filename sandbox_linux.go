//go:build linux

package sandbox

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/greatliontech/sandbox/internal/nslinux"
	"github.com/greatliontech/sandbox/internal/rlimit"
	"golang.org/x/sys/unix"
)

// initConfig is the JSON payload handed to the re-exec'd init process.
// Root and every bind's Target are canonical paths resolved by the
// parent: the one place the grant-to-target mapping is computed, so
// validation, the bind, and the mountinfo listing (which records
// canonical mount points) agree on one string.
type initConfig struct {
	initCommon
	Hostname  string `json:"hostname,omitempty"`
	Root      string `json:"root,omitempty"`
	StageRoot bool   `json:"stage_root,omitempty"`
	Binds     []bind `json:"binds,omitempty"`
	// LateRlimits and PidsMax land right before exec: the process-count
	// and address-space bounds that fit the payload do not fit the
	// multithreaded init and its runtime's reservations.
	LateRlimits []rlimit.Limit `json:"late_rlimits,omitempty"`
	PidsMaxFile string         `json:"pids_max_file,omitempty"`
	PidsMax     uint64         `json:"pids_max,omitempty"`
	// Landlock is the OS row's allowlist over the world at its host
	// paths, its rights those of ABI LandlockABI; DenyNetwork is that
	// row's network denial.
	Landlock    []nslinux.LandlockRule `json:"landlock,omitempty"`
	LandlockABI int                    `json:"landlock_abi,omitempty"`
	DenyNetwork bool                   `json:"deny_network,omitempty"`
}

type linuxSandbox struct {
	spec Spec
	row  row // the row that ran; meaningful once cmd is set
	cmd  *exec.Cmd

	mu       sync.Mutex // guards bounds, final, and cpuKills across Wait, release, Destroy, Stats
	bounds   bounds
	final    *Stats // the accounting read at Wait, before the cgroup went
	cpuKills uint64 // the CPU bound's kill, told at the reap from the dead process's CPU time (Wait)

	outcome outcome // Wait's reaping memoized: Destroy waits too
}

func newSandbox(spec Spec) (Sandbox, error) {
	return &linuxSandbox{spec: spec}, nil
}

// selection is the one selection site: the host's facts and the row
// they reach for a spec granting the network or not, with what fails
// for the rows passed over. Start runs from it; reach reports it.
func selection(ctx context.Context, network bool) (hostFacts, row, []string, error) {
	facts, err := hostFactsFor(ctx)
	if err != nil {
		return hostFacts{}, row{}, nil, err
	}
	r, below := selectRow(facts, network)
	return facts, r, below, nil
}

// reach is the selection reported: Reach's answer on Linux.
func reach(ctx context.Context, spec Spec) (Isolation, []string, error) {
	_, r, below, err := selection(ctx, spec.Network)
	if err != nil {
		return None, nil, err
	}
	return r.tier, below, nil
}

// Tier is the tier of the row that ran: the row is set only when
// Start has succeeded, so until then the zero row's tier, None, says
// nothing has applied, and from then on all-or-nothing application
// makes the selected row's tier the tier of what fully applied
// (docs/specs/sandbox.md, "Tier is derived").
func (s *linuxSandbox) Tier() Isolation { return s.row.tier }

// Start selects the row this host's facts satisfy, refuses below
// MinTier before anything is cloned, resolves the world and the
// bounds, and runs the init; it returns once the init has execed the
// target, or with why it did not.
func (s *linuxSandbox) Start(ctx context.Context) error {
	if s.cmd != nil {
		return errors.New("sandbox: already started")
	}
	facts, r, below, err := selection(ctx, s.spec.Network)
	if err != nil {
		return err
	}
	if r.tier < s.spec.MinTier {
		return &TierError{Reached: r.tier, Required: s.spec.MinTier, Lacking: below}
	}
	w, err := resolveWorld(s.spec, r, facts.landlockABI)
	if err != nil {
		return err
	}
	b, err := selectBounds(ctx, s.spec.Limits, nslinux.DefaultHierarchy())
	if err != nil {
		return err
	}
	// From here every failure path releases the cgroup, which nothing
	// else would, and leaves no accounting behind for a run that never
	// happened.
	fail := func(err error) error {
		if b.cgroup != nil {
			_ = b.cgroup.Delete()
		}
		return err
	}

	cfg := initConfig{
		initCommon:  initCommon{Row: r.tier.String(), WorkDir: w.workDir, Rlimits: b.rlimits, Cmd: w.cmd, Args: s.spec.Args, Env: payloadEnv(s.spec)},
		Hostname:    s.spec.Hostname,
		Root:        w.root,
		StageRoot:   w.stageRoot,
		Binds:       w.binds,
		LateRlimits: b.late,
		PidsMax:     b.pidsMax,
		Landlock:    w.landlock,
		LandlockABI: facts.landlockABI,
		DenyNetwork: r.tier == OS && !s.spec.Network,
	}
	if b.cgroup != nil && b.pidsMax > 0 {
		cfg.PidsMaxFile = filepath.Join(b.cgroup.Dir, "pids.max")
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	// Cancellation kills by the strongest tie the run holds (killRun).
	cmd.Cancel = func() error { return killRun(r, b, cmd.Process) }
	cmd.Stdin = s.spec.Stdin
	cmd.Stdout = s.spec.Stdout
	cmd.Stderr = s.spec.Stderr
	cmd.SysProcAttr = sysProcAttr(r, s.spec.Network)
	// Born bounded: the child is cloned straight into its cgroup, so
	// no instruction of it runs unaccounted and nothing migrates
	// later (rootless placement could not migrate across the
	// delegation boundary anyway). The descriptor is closed once the
	// clone has it.
	var cgroupFD *os.File
	if b.cgroup != nil {
		cgroupFD, err = b.cgroup.OpenFD()
		if err != nil {
			return fail(err)
		}
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(cgroupFD.Fd())
	}
	started := func() error {
		if cgroupFD != nil {
			runtime.KeepAlive(cgroupFD)
			cgroupFD.Close()
		}
		return nil
	}
	err = startInit(ctx, r.tier, cmd, &cfg, started, func() { _ = killRun(r, b, cmd.Process) })
	if cgroupFD != nil {
		cgroupFD.Close() // a start that never ran started
	}
	if err != nil {
		return fail(err)
	}
	s.mu.Lock()
	s.bounds = b
	s.mu.Unlock()
	s.cmd = cmd
	s.row = r
	return nil
}

// world is the resolved shape of a run: the tree to pivot to (the
// Strong row only), the binds to place there, the OS row's allowlist
// over the same world at its host paths, and the entrypoint and
// working directory as the init sees them.
type world struct {
	root      string
	stageRoot bool
	binds     []bind
	landlock  []nslinux.LandlockRule
	cmd       string
	workDir   string
}

// resolveWorld checks, before anything is cloned, that every stated
// intent has somewhere to land on row r: the spelling checks, the
// row's own refusals, then the tree resolution every platform
// shares (resolveTree), mapped to the row's mechanism. Under a Root,
// the Strong row pivots to the tree and binds the grants and the
// rendezvous directory inside it; without a Root, it remounts the
// private host mount tree read-only except ReadWrite grants and the
// rendezvous directory and mounts the isolated read-only /proc and
// minimal /dev substrate. The OS row has no mount namespace, so it
// cannot present a tree at "/" (docs/specs/sandbox.md, "Root is
// world-restriction"): under a Root it allowlists the tree read/exec,
// the five basic /dev pseudo-devices read/write, ReadOnly grants
// read/exec, and ReadWrite grants and the rendezvous directory
// read/write (requiring a static ELF entrypoint via checkELF); without
// a Root it allowlists "/" read/exec with the same five /dev
// pseudo-devices and grant rules so the host view is readable and
// executable (dynamic executables and scripts load normally) while
// writes outside ReadWrite grants and the rendezvous directory remain
// denied. A failure is ErrUndeliverable: the host cannot do what was
// asked. landlockABI is the ABI the OS row's rights are spelled for.
func resolveWorld(spec Spec, r row, landlockABI int) (world, error) {
	// The native-ABI rule is the Strong and OS rows': their guard
	// kills a foreign-ABI call, so a foreign entrypoint could not run
	// there; under a Root the OS row loads static entrypoints only.
	checkEntry := func(string) error { return nil }
	switch r.tier {
	case Strong:
		checkEntry = func(p string) error { return checkELF(p, false) }
	case OS:
		checkEntry = func(p string) error { return checkELF(p, spec.Root != "") }
	}
	t, err := resolveWorldTree(spec, r, checkEntry)
	if err != nil {
		return world{}, err
	}
	w := world{cmd: spec.Exec, workDir: spec.WorkDir, root: t.root}
	if r.tier == OS {
		// The tree at its host path: the entrypoint inside it, and
		// the working directory too — the tree's root where none is
		// stated, as the pivoted row's "/" is, never the caller's.
		w.cmd, w.workDir = t.hostCmd, t.hostWorkDir
	}
	// A row without a mount namespace binds nothing: its read-write
	// grants and rendezvous directory are the host paths they already
	// are. The OS row allowlists them there instead.
	switch r.tier {
	case Strong:
		if t.root != "" {
			stage, resolvedWD, err := checkRootSubstrate(t, spec.Root, spec.Exec, spec.WorkDir)
			if err != nil {
				return world{}, err
			}
			w.stageRoot = stage
			w.workDir = resolvedWD
		} else {
			if w.workDir == "" {
				wd, err := os.Getwd()
				if err != nil {
					return world{}, fmt.Errorf("%w: workdir: %v", ErrUndeliverable, err)
				}
				t.hostWorkDir = wd
			}
			resolvedWD, err := checkHostSubstrate(t)
			if err != nil {
				return world{}, err
			}
			t.hostWorkDir = resolvedWD
			w.workDir = resolvedWD
		}
		w.binds = t.binds
	case OS:
		if err := checkOSRootSubstrate(spec.Root, t); err != nil {
			return world{}, err
		}
		w.landlock = landlockRules(t.root, t.binds, landlockABI)
	}
	if err := t.checkUnread(); err != nil {
		return world{}, err
	}
	return w, nil
}

func linuxSubstrateSubtree(rel string) (string, bool) {
	for _, sub := range []string{"proc", "dev"} {
		if rel == sub || strings.HasPrefix(rel, sub+"/") {
			return sub, true
		}
	}
	return "", false
}

func checkSubstrateTreePath(what, treePath string) error {
	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(treePath)), "/")
	if sub, ok := linuxSubstrateSubtree(rel); ok {
		return fmt.Errorf("%w: %s overlaps Linux execution substrate /%s", ErrUndeliverable, what, sub)
	}
	return nil
}

// checkSubstrateBinds refuses any bind that targets root itself, lands
// on or beneath /proc or /dev under root, or hops through /proc or /dev
// anywhere along its source path on the host so caller grants and
// rendezvous directories never collide with Linux's execution
// substrate.
func checkSubstrateBinds(root string, binds []bind) error {
	check := func(source, target string) error {
		rel, rerr := filepath.Rel(root, target)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return fmt.Errorf("%w: %s overlaps Linux execution substrate /proc and /dev", ErrUndeliverable, source)
		}
		if sub, ok := linuxSubstrateSubtree(rel); ok {
			return fmt.Errorf("%w: %s overlaps Linux execution substrate /%s", ErrUndeliverable, source, sub)
		}
		return nil
	}
	for _, b := range binds {
		if root == "/" {
			if err := check(b.Source, b.Source); err != nil {
				return err
			}
		}
		if err := check(b.Source, b.Target); err != nil {
			return err
		}
		_, _, err := walkInTree("/", b.Source, func(cur string) error {
			return checkSubstrateTreePath(b.Source, cur)
		})
		if err != nil {
			if errors.Is(err, ErrUndeliverable) {
				return err
			}
			return fmt.Errorf("%w: %s: %v", ErrUndeliverable, b.Source, err)
		}
	}
	return nil
}

func checkSubstrateExec(statedExec, resolvedExec string) error {
	return checkSubstrateTreePath("exec "+statedExec, resolvedExec)
}

func checkSubstrateWorkDir(root, workDir string) error {
	relWD, rerr := filepath.Rel(root, workDir)
	if rerr != nil {
		return nil
	}
	relWD = filepath.ToSlash(relWD)
	for _, sub := range []string{"proc", "dev"} {
		if strings.HasPrefix(relWD, sub+"/") {
			return fmt.Errorf("%w: workdir /%s lies beneath Linux execution substrate /%s", ErrUndeliverable, relWD, sub)
		}
	}
	return nil
}

// checkStrongExecAndWorkDir walks statedExec and (when non-empty)
// statedWorkDir inside subRoot, refusing any path or intermediate
// symlink hop that collides with the Strong row's /proc or /dev
// execution substrate, and returns the resolved tree-absolute working
// directory.
func checkStrongExecAndWorkDir(subRoot, statedExec, statedWorkDir string) (string, error) {
	execFI, _, err := walkInTree(subRoot, statedExec, func(cur string) error {
		return checkSubstrateExec(statedExec, cur)
	})
	if err != nil {
		if errors.Is(err, ErrUndeliverable) {
			return "", err
		}
		return "", fmt.Errorf("%w: exec %s: %v", ErrUndeliverable, statedExec, err)
	}
	if execFI.IsDir() {
		return "", fmt.Errorf("%w: exec %s is a directory", ErrUndeliverable, statedExec)
	}
	if statedWorkDir == "" {
		return "", nil
	}
	wdFI, resolvedWD, err := walkInTree(subRoot, statedWorkDir, func(cur string) error {
		return checkSubstrateWorkDir("/", cur)
	})
	if err != nil {
		if errors.Is(err, ErrUndeliverable) {
			return "", err
		}
		return "", fmt.Errorf("%w: workdir %s: %v", ErrUndeliverable, statedWorkDir, err)
	}
	if !wdFI.IsDir() {
		return "", fmt.Errorf("%w: workdir %s is not a directory", ErrUndeliverable, statedWorkDir)
	}
	return resolvedWD, nil
}

func linuxSubstrateTargets() []string {
	linuxDevices := nslinux.LinuxDevices()
	devs := make([]string, 0, len(linuxDevices)+2)
	for _, name := range linuxDevices {
		devs = append(devs, "/dev/"+name)
	}
	return append(devs, "/proc", "/dev")
}

// checkLinuxRootSubstrate refuses a Root that collides with Linux's
// /proc or /dev execution substrate on the Strong or OS row: "/"
// itself, any Root targeting or hopping through /proc or /dev on the
// host, or any Root whose host entry (mounts beneath included)
// overlaps the five /dev pseudo-devices, /proc, or /dev.
func checkLinuxRootSubstrate(specRoot string, t treeWorld) (unreadErr, err error) {
	if t.root == "/" {
		return nil, fmt.Errorf("%w: root %s overlaps Linux execution substrate /proc and /dev", ErrUndeliverable, specRoot)
	}
	walkPath := specRoot
	if !filepath.IsAbs(walkPath) {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("%w: root %s: %v", ErrUndeliverable, specRoot, err)
		}
		walkPath = wd + "/" + walkPath
	}
	_, _, err = walkInTree("/", walkPath, func(cur string) error {
		return checkSubstrateTreePath("root "+specRoot, cur)
	})
	if err != nil {
		if errors.Is(err, ErrUndeliverable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: root %s: %v", ErrUndeliverable, specRoot, err)
	}
	return t.checkSubstrateRoot(specRoot, "Linux execution substrate", linuxSubstrateTargets())
}

// checkLinuxSubstrateBinds refuses any caller grant or rendezvous
// directory that collides with Linux's /proc or /dev execution
// substrate: by target (/proc or /dev under subRoot, or subRoot
// itself), by intermediate symlink hop on the host, or by host-entry
// identity and mount-origin lineage against the five /dev
// pseudo-devices, /proc, and /dev (including bind mounts of /proc,
// /dev, or submounts such as /dev/shm at or beneath a granted path).
func checkLinuxSubstrateBinds(subRoot string, t treeWorld) (unreadErr, err error) {
	if err := checkSubstrateBinds(subRoot, t.binds); err != nil {
		return nil, err
	}
	return t.judgeSubstrateDevices("Linux execution substrate", linuxSubstrateTargets(), false, false)
}

// checkHostSubstrate verifies that the Strong row without a Root can
// mount its isolated /proc and /dev over "/" without colliding with
// t.exec, t.hostWorkDir, or any caller bind, returning the canonical
// resolved working directory.
func checkHostSubstrate(t treeWorld) (string, error) {
	resolvedWD, err := checkStrongExecAndWorkDir("/", t.exec, t.hostWorkDir)
	if err != nil {
		return "", err
	}
	bindsUnreadErr, err := checkLinuxSubstrateBinds("/", t)
	if err != nil {
		return "", err
	}
	if bindsUnreadErr != nil {
		return "", bindsUnreadErr
	}
	return resolvedWD, nil
}

// checkRootSubstrate verifies that the Linux Strong row can mount the
// execution substrate (/proc and /dev) inside t.root without modifying
// t.root or colliding with t.root itself, statedExec, statedWorkDir, or
// any caller bind: t.root may not target "/", hop through /proc or
// /dev, or overlap /proc, /dev, or the five substrate devices; /proc
// and /dev in t.root must either be absent (triggering non-mutating
// tmpfs staging, which requires reading t.root) or real non-symlink
// directories; statedExec may not reside at, beneath, or hop through
// /proc or /dev; statedWorkDir may not lie beneath or hop through /proc
// or /dev; and no bind target, source hop, or host entry may collide
// with /proc or /dev.
func checkRootSubstrate(t treeWorld, specRoot, statedExec, statedWorkDir string) (stageRoot bool, resolvedWD string, err error) {
	rootUnreadErr, err := checkLinuxRootSubstrate(specRoot, t)
	if err != nil {
		return false, "", err
	}
	for _, sub := range []string{"proc", "dev"} {
		fi, lerr := os.Lstat(filepath.Join(t.root, sub))
		switch {
		case errors.Is(lerr, os.ErrNotExist):
			stageRoot = true
		case lerr != nil:
			return false, "", fmt.Errorf("%w: root /%s: %v", ErrUndeliverable, sub, lerr)
		case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
			return false, "", fmt.Errorf("%w: root /%s is not a directory", ErrUndeliverable, sub)
		}
	}
	if stageRoot {
		f, oerr := os.Open(t.root)
		if oerr != nil {
			return false, "", fmt.Errorf("%w: root %s cannot be read for substrate staging: %v", ErrUndeliverable, t.root, oerr)
		}
		_ = f.Close()
	}
	resolvedWD, err = checkStrongExecAndWorkDir(t.root, statedExec, statedWorkDir)
	if err != nil {
		return false, "", err
	}
	bindsUnreadErr, err := checkLinuxSubstrateBinds(t.root, t)
	if err != nil {
		return false, "", err
	}
	if rootUnreadErr != nil {
		return false, "", rootUnreadErr
	}
	if bindsUnreadErr != nil {
		return false, "", bindsUnreadErr
	}
	return stageRoot, resolvedWD, nil
}

// checkOSRootSubstrate verifies that neither t.root (when set) nor any
// caller grant or rendezvous directory collides with Linux's /proc or
// /dev execution substrate on the OS row — either by target (/proc or
// /dev under t.root or "/", "/" itself as Root, or an intermediate hop)
// or by host-entry identity and mount-origin lineage against the five
// /dev pseudo-devices, /proc, and /dev (preventing a symlink, bind
// mount, submount, or parent directory from colliding with the
// substrate or silently turning a ReadOnly tree or grant writable under
// Landlock's union semantics).
func checkOSRootSubstrate(specRoot string, t treeWorld) error {
	var rootUnreadErr error
	subRoot := "/"
	if t.root != "" {
		var err error
		rootUnreadErr, err = checkLinuxRootSubstrate(specRoot, t)
		if err != nil {
			return err
		}
		subRoot = t.root
	}
	bindsUnreadErr, err := checkLinuxSubstrateBinds(subRoot, t)
	if err != nil {
		return err
	}
	if rootUnreadErr != nil {
		return rootUnreadErr
	}
	return bindsUnreadErr
}

// landlockRules is the OS row's allowlist over the resolved world:
// the tree (or "/" when no tree is stated) readable and executable
// throughout, plus the five basic execution pseudo-devices read/write
// (never execute or ioctl); each grant at its canonical host path,
// readable and executable, and with every right the ABI handles unless
// read-only; the rendezvous directory with every right.
func landlockRules(root string, binds []bind, abi int) []nslinux.LandlockRule {
	readExec := nslinux.LandlockRead() | nslinux.LandlockExecute()
	devRW := nslinux.LandlockDeviceRW()
	everything := nslinux.LandlockFS(abi)
	base := root
	if base == "" {
		base = "/"
	}
	rules := []nslinux.LandlockRule{{Path: base, Access: readExec}}
	for _, name := range nslinux.LinuxDevices() {
		rules = append(rules, nslinux.LandlockRule{Path: "/dev/" + name, Access: devRW})
	}
	for _, b := range binds {
		access := readExec
		if !b.ReadOnly {
			access = everything
		}
		rules = append(rules, nslinux.LandlockRule{Path: b.hostSource(), Access: access})
	}
	return rules
}

// checkELF refuses an entrypoint built for a foreign machine: the
// Strong and OS rows run the native syscall ABI only, and their
// guard kills a foreign-ABI call at the first system call, so such a
// payload could not run at all — a stated intent the row cannot
// deliver, known before exec. It refuses only on a machine it
// actually read: a file that is not an ELF image (a script) or one
// that cannot be read (execute-only, or unreadable in a shared tree —
// execve needs no read permission) passes, and the arch guard is the
// backstop for what the check could not see. With static set — the
// OS row under a Root — the entrypoint must load without the
// image-absolute layout that row does not present: a file that is
// not an ELF image (a script names an interpreter the host would
// resolve), one that cannot be read, or one asking an interpreter (a
// dynamic executable, whose loader and libraries live at
// image-absolute paths) is refused, the check being the only thing
// between the payload and a wrong world.
func checkELF(path string, static bool) error {
	f, err := elf.Open(path)
	if err != nil {
		if static {
			return fmt.Errorf("cannot be read as an ELF image (%v); this row loads static ELF entrypoints from the tree only", err)
		}
		return nil
	}
	defer f.Close()
	if static {
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP {
				return errors.New("dynamically linked: this row loads static entrypoints from the tree only, having no image-absolute layout to load against")
			}
		}
	}
	var wantMachine elf.Machine
	var wantClass elf.Class
	switch runtime.GOARCH {
	case "amd64":
		wantMachine, wantClass = elf.EM_X86_64, elf.ELFCLASS64
	case "arm64":
		wantMachine, wantClass = elf.EM_AARCH64, elf.ELFCLASS64
	case "386":
		wantMachine, wantClass = elf.EM_386, elf.ELFCLASS32
	case "arm":
		wantMachine, wantClass = elf.EM_ARM, elf.ELFCLASS32
	default:
		return fmt.Errorf("the native ABI on %s is unknown to this row", runtime.GOARCH)
	}
	if f.Machine != wantMachine || f.Class != wantClass {
		return fmt.Errorf("built for %s (%s); this row runs %s (%s) only", f.Machine, f.Class, wantMachine, wantClass)
	}
	return nil
}

// Wait reaps the process and reports how it ended, together with the
// run's final accounting. The accounting is read while the cgroup
// still exists, then the cgroup is released; a run whose accounting
// cannot be read is not a run known to have stayed in bounds, and
// Wait fails. A cgroup that cannot be released yet — the kernel is
// still offlining it — keeps the exit status: Wait returns it along
// with the release error, the cgroup stays owned, and Destroy retries
// the release. Wait is memoized: Destroy waits too, and a second call
// returns the first's outcome.
func (s *linuxSandbox) Wait() (ExitStatus, error) {
	if s.cmd == nil {
		return ExitStatus{}, errors.New("sandbox: not started")
	}
	if !s.outcome.begin() {
		// A later Wait finds what the first did (waiting for it where
		// it is still reaping); a release that failed earlier is
		// retried, not forgotten, the outcome itself what it was.
		status, err := s.outcome.result()
		if rerr := s.outcome.release(s.release); rerr != nil {
			return status, errors.Join(err, rerr)
		}
		return status, err
	}
	// The payload's own CPU time is read from its zombie before the
	// reap when a CPU bound was stated: the reap's rusage adds the
	// time of every child the payload reaped, which RLIMIT_CPU, a
	// bound on the process alone, never counts.
	var own time.Duration
	var ownErr error
	s.mu.Lock()
	cpuLimit := s.bounds.cpu
	s.mu.Unlock()
	if cpuLimit > 0 {
		own, ownErr = zombieCPUTime(s.cmd.Process.Pid)
	}
	status, err := reaped(s.cmd, s.cmd.Wait())
	if err != nil {
		s.outcome.end(ExitStatus{}, err)
		return ExitStatus{}, errors.Join(err, s.outcome.release(s.release))
	}
	// RLIMIT_CPU ends the run with a kill at the limit, its soft and
	// hard limits one; the kill is the bound's where the dead
	// process's own CPU time, read from the clock the kernel checks
	// the limit on, reached the bound. A kill by another hand once
	// that clock reached the bound is misattributed, the one cost; a
	// clock short of the bound leaves a kill unattributed, never
	// attributes another's.
	var waitErr error
	s.mu.Lock()
	if s.bounds.cpu > 0 && status.Signaled && status.Signal == syscall.SIGKILL && ownErr == nil && own >= s.bounds.cpu {
		s.cpuKills = 1
	}
	if s.bounds.cgroup != nil {
		st, serr := s.bounds.stats()
		if serr != nil {
			waitErr = serr
		} else {
			s.final = &st
		}
	}
	s.mu.Unlock()
	s.outcome.end(status, waitErr)
	if rerr := s.outcome.release(s.release); rerr != nil {
		return status, errors.Join(waitErr, rerr)
	}
	return status, waitErr
}

// release deletes the run's cgroup once; idempotent, and a failure
// leaves the cgroup owned for a later retry.
func (s *linuxSandbox) release() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bounds.cgroup == nil {
		return nil
	}
	if err := s.bounds.cgroup.Delete(); err != nil {
		return err
	}
	s.bounds.cgroup = nil
	return nil
}

func (s *linuxSandbox) Signal(sig os.Signal) error {
	if s.cmd == nil || s.cmd.Process == nil {
		return errors.New("sandbox: not started")
	}
	return s.cmd.Process.Signal(sig)
}

// Destroy tears the sandbox down: kills the process if it still
// runs — through the cgroup where the run was placed in one — reaps
// it, and releases the cgroup. Safe after Wait, and Wait afterwards
// returns the run's outcome.
func (s *linuxSandbox) Destroy() error {
	if s.cmd == nil || s.cmd.Process == nil {
		return nil
	}
	if !s.outcome.ended() {
		s.mu.Lock()
		b := s.bounds
		s.mu.Unlock()
		_ = killRun(s.row, b, s.cmd.Process)
	}
	_, err := s.Wait()
	return err
}

func (s *linuxSandbox) Stats() (Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.final != nil {
		st := *s.final
		st.CPUKills = s.cpuKills
		return st, nil
	}
	st, err := s.bounds.stats()
	st.CPUKills = s.cpuKills
	return st, err
}

// zombieCPUTime waits for the process to exit without reaping it and
// reads its CPU time from its process CPU clock — the profiling
// clock of the thread group, user and system time summed as the
// kernel charges them, tick by tick where it accounts by the tick —
// which is the clock RLIMIT_CPU is checked on: a reading from it is
// the limit's own, where the zombie's /proc stat reports times
// rescaled to the scheduler's precise runtime, a second clock that
// drifts from the first under contention. The zombie keeps its
// group's clock until it is reaped, so the reading precedes the
// reap.
func zombieCPUTime(pid int) (time.Duration, error) {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			if err != nil {
				return 0, err
			}
			break
		}
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(processCPUClock(pid), &ts); err != nil {
		return 0, fmt.Errorf("the process CPU clock of %d: %w", pid, err)
	}
	return time.Duration(ts.Nano()), nil
}

// processCPUClock is the clock id of a process's profiling CPU clock
// as the kernel spells it: the pid's complement shifted past the
// three bits that name the clock, CPUCLOCK_PROF being zero, the
// per-thread bit clear (MAKE_PROCESS_CPUCLOCK).
func processCPUClock(pid int) int32 {
	return int32(^pid) << 3
}

// cloneFlags returns the namespace creation flags. Network isolation (a new,
// empty net namespace) is the default; granting network shares the host's.
func cloneFlags(network bool) uintptr {
	flags := uintptr(syscall.CLONE_NEWUSER |
		syscall.CLONE_NEWNS |
		syscall.CLONE_NEWPID |
		syscall.CLONE_NEWUTS |
		syscall.CLONE_NEWIPC)
	if !network {
		flags |= syscall.CLONE_NEWNET
	}
	return flags
}

// composeInit reads the config and composes the row's world,
// returning the config the exec needs. The Strong row sets the
// hostname, composes the world, and hardens; the Minimal row enters
// the working directory and applies the bounds, nothing else.
func composeInit() (execPlan, error) {
	cfg, err := readInitConfig[initConfig]()
	if err != nil {
		return execPlan{}, err
	}

	var strong, osRow bool
	switch cfg.Row {
	case Strong.String():
		strong = true
	case OS.String():
		osRow = true
	case Minimal.String():
	default:
		// The parent names the row it selected; a name this init
		// does not know is a protocol fault, never a row to run.
		return execPlan{}, fmt.Errorf("unknown row %q", cfg.Row)
	}

	// The cgroup's pids.max is opened while the host view is still
	// writable and written last (see initConfig.PidsMaxFile). On the
	// Strong row it is opened after PrivatizeMounts on a detached bind
	// so /sys/fs/cgroup holds zero active writers when remounted
	// MS_RDONLY.
	var pidsMax *os.File
	defer func() {
		if pidsMax != nil {
			_ = pidsMax.Close()
		}
	}()
	if cfg.PidsMaxFile != "" && !strong {
		pidsMax, err = os.OpenFile(cfg.PidsMaxFile, os.O_WRONLY, 0)
		if err != nil {
			return execPlan{}, fmt.Errorf("process bound: %w", err)
		}
	}
	if strong {
		if cfg.Hostname != "" {
			if err := syscall.Sethostname([]byte(cfg.Hostname)); err != nil {
				return execPlan{}, fmt.Errorf("sethostname: %w", err)
			}
		}
		if err := nslinux.PrivatizeMounts(); err != nil {
			return execPlan{}, err
		}
		if cfg.PidsMaxFile != "" {
			pidsMax, err = nslinux.OpenDetachedWrite(cfg.PidsMaxFile)
			if err != nil {
				return execPlan{}, fmt.Errorf("process bound: %w", err)
			}
		}
		if err := composeWorld(cfg); err != nil {
			return execPlan{}, err
		}
	}
	if cfg.WorkDir != "" {
		if err := syscall.Chdir(cfg.WorkDir); err != nil {
			return execPlan{}, intentError{fmt.Errorf("chdir %s: %w", cfg.WorkDir, err)}
		}
	}
	if err := rlimit.Set(cfg.Rlimits); err != nil {
		return execPlan{}, intentError{err}
	}
	if osRow {
		// The OS row's allowlist over the world, which sets
		// no_new_privs, ahead of the filters.
		if err := nslinux.RestrictLandlock(cfg.LandlockABI, cfg.Landlock, cfg.DenyNetwork); err != nil {
			// A rule's path gone since the parent resolved it is the
			// intent with nowhere to land, not the mechanism failing.
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
				return execPlan{}, intentError{err}
			}
			return execPlan{}, err
		}
		if err := harden(func(native nslinux.Arch) nslinux.SeccompPolicy { return osSeccompPolicy(native, !cfg.DenyNetwork) }); err != nil {
			return execPlan{}, err
		}
	}
	if strong {
		// Hardening, last and in this order (docs/specs/sandbox.md,
		// Strong row): every capability set emptied so the payload
		// holds none even as the namespace's mapped root — after the
		// mounts, which needed CAP_SYS_ADMIN — then the filters.
		if err := nslinux.DropAllCapabilities(); err != nil {
			return execPlan{}, err
		}
		if err := harden(strongSeccompPolicy); err != nil {
			return execPlan{}, err
		}
	}
	// The process-count bound, last: from here to exec nothing forks
	// or spawns a thread.
	if pidsMax != nil {
		if _, err := fmt.Fprintf(pidsMax, "%d", cfg.PidsMax); err != nil {
			return execPlan{}, fmt.Errorf("process bound: %w", err)
		}
		if err := pidsMax.Close(); err != nil {
			pidsMax = nil
			return execPlan{}, fmt.Errorf("process bound: %w", err)
		}
		pidsMax = nil
	}
	if err := rlimit.Set(cfg.LateRlimits); err != nil {
		return execPlan{}, intentError{err}
	}
	return execPlan{Cmd: cfg.Cmd, Args: cfg.Args, Env: cfg.Env}, nil
}

// harden loads the arch guard and then the native-ABI filter policy
// gives, which deny from the moment they load and set no_new_privs.
// Each verb pins the goroutine to its thread, and exec follows on it.
func harden(policy func(nslinux.Arch) nslinux.SeccompPolicy) error {
	native, err := nslinux.NativeArch()
	if err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	if err := nslinux.LoadArchGuard(native); err != nil {
		return err
	}
	return nslinux.LoadSeccomp(native, policy(native))
}

// composeWorld delivers the Strong row's world inside the already
// privatized mount namespace (docs/specs/sandbox.md, "Root is
// world-restriction").
// Under a Root: when Root lacks /proc or /dev (cfg.StageRoot),
// nslinux.StageRoot overmounts Root with an in-memory tmpfs carrying
// binds of Root's top-level entries plus empty /proc and /dev
// mountpoints; every bind — grants and the rendezvous directory — lands
// on its canonical target in the tree; nslinux.MountSubstrate mounts
// the read-only /dev pseudo-devices and read-only PID-namespace /proc;
// the tree is pivoted to "/"; and nslinux.RemountHostReadOnly remounts
// the pivoted mount namespace read-only and nodev throughout (covering
// "/", staged top-level binds, unstaged Root submounts, and ReadOnly
// grants and their submounts while keeping ReadWrite grants and
// RuntimeDir writable and skipping /proc, /dev, autofs, covered mounts,
// and other-user-barred submounts). The tree on disk is never written:
// staging and pivot write nothing into Root, and the binds land on
// entries the caller placed.
// Without a Root: writable binds (ReadWrite grants and RuntimeDir) are
// self-bound at their canonical host targets, the rest of the private
// host mount tree is remounted read-only and nodev throughout via
// nslinux.RemountHostReadOnly, and nslinux.MountSubstrate("/") mounts
// the sandbox's own read-only PID-namespace /proc and minimal read-only
// /dev over "/".
func composeWorld(cfg initConfig) error {
	if cfg.Root == "" {
		var writable []string
		for _, b := range cfg.Binds {
			src := b.hostSource()
			if b.ReadOnly {
				if _, err := os.Stat(src); err != nil {
					if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
						return intentError{err}
					}
					return err
				}
				continue
			}
			if err := nslinux.BindMount(src, b.Target); err != nil {
				if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
					return intentError{err}
				}
				return err
			}
			writable = append(writable, b.Target)
		}
		if err := nslinux.RemountHostReadOnly(writable, nil, "/proc/self/mountinfo"); err != nil {
			return err
		}
		if err := nslinux.MountSubstrate("/"); err != nil {
			return err
		}
		if err := unix.Chdir("/"); err != nil {
			return fmt.Errorf("chdir /: %w", err)
		}
		return nil
	}
	if cfg.StageRoot {
		if err := nslinux.StageRoot(cfg.Root); err != nil {
			return err
		}
	}
	var writable, readOnly []string
	for _, b := range cfg.Binds {
		if err := nslinux.BindMount(b.hostSource(), b.Target); err != nil {
			// A source or target gone since the parent resolved
			// it is the intent with nowhere to land, not the
			// mechanism failing.
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
				return intentError{err}
			}
			return err
		}
		rel, err := filepath.Rel(cfg.Root, b.Target)
		if err != nil {
			return fmt.Errorf("bind target %s: %w", b.Target, err)
		}
		pivoted := filepath.Join("/", filepath.ToSlash(rel))
		if b.ReadOnly {
			readOnly = append(readOnly, pivoted)
		} else {
			writable = append(writable, pivoted)
		}
	}
	if err := nslinux.MountSubstrate(cfg.Root); err != nil {
		return err
	}
	if err := nslinux.PivotRoot(cfg.Root); err != nil {
		return err
	}
	return nslinux.RemountHostReadOnly(writable, readOnly, "/proc/self/mountinfo")
}

// runStage is the second stage of a staged plan, which no Linux row
// uses: an init reaching it is the protocol breached.
func runStage() {
	fmt.Fprintln(os.Stderr, "sandbox-init: no second stage on this platform")
	os.Exit(127)
}
