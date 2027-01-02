//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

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
	Hostname     string                `json:"hostname,omitempty"`
	AsInit       bool                  `json:"as_init,omitempty"`
	Root         string                `json:"root,omitempty"`
	StageRoot    bool                  `json:"stage_root,omitempty"`
	StageTargets []nslinux.StageTarget `json:"stage_targets,omitempty"`
	Binds        []bind                `json:"binds,omitempty"`
	// LateRlimits and PidsMax land right before exec: the process-count
	// and address-space bounds that fit the payload do not fit the
	// multithreaded init and its runtime's reservations.
	LateRlimits     []rlimit.Limit `json:"late_rlimits,omitempty"`
	PidsMaxFile     string         `json:"pids_max_file,omitempty"`
	PidsMax         uint64         `json:"pids_max,omitempty"`
	SigFD           int            `json:"sig_fd,omitempty"`
	ExitFD          int            `json:"exit_fd,omitempty"`
	PayloadCgroupFD int            `json:"payload_cgroup_fd,omitempty"`
	MeasureCPU      bool           `json:"measure_cpu,omitempty"`
	// Landlock is the OS row's allowlist over the world at its host
	// paths, its rights those of ABI LandlockABI; DenyNetwork is that
	// row's network denial.
	Landlock    []nslinux.LandlockRule `json:"landlock,omitempty"`
	LandlockABI int                    `json:"landlock_abi,omitempty"`
	DenyNetwork bool                   `json:"deny_network,omitempty"`
}

type linuxSandbox struct {
	spec  Spec
	row   row // the row that ran; meaningful once cmd is set
	cmd   *exec.Cmd
	exitR *os.File // non-nil when Strong PID-1 init supervises non-init payload

	sigMu     sync.Mutex
	sigFD     int  // >= 0 while supervised signal control socket is open
	sigClosed bool // true once a supervised run's signal control socket has closed

	mu       sync.Mutex // guards bounds, final, and cpuKills across Wait, release, Destroy, Stats
	bounds   bounds
	final    *Stats // the accounting read at Wait, before the cgroup went
	cpuKills uint64 // the CPU bound's kill, told at the reap from the dead process's CPU time (Wait)

	outcome outcome // Wait's reaping memoized: Destroy waits too
}

func newSandbox(spec Spec) (Sandbox, error) {
	return &linuxSandbox{spec: spec, sigFD: -1}, nil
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

	supervised := r.tier == Strong && !s.spec.AsInit
	cfg := initConfig{
		initCommon:   initCommon{Row: r.tier.String(), WorkDir: w.workDir, Rlimits: b.rlimits, Cmd: w.cmd, Args: s.spec.Args, Env: payloadEnv(s.spec)},
		Hostname:     s.spec.Hostname,
		AsInit:       s.spec.AsInit,
		Root:         w.root,
		StageRoot:    w.stageRoot,
		StageTargets: w.stageTargets,
		Binds:        w.binds,
		LateRlimits:  b.late,
		PidsMax:      b.pidsMax,
		MeasureCPU:   b.cpu > 0,
		Landlock:     w.landlock,
		LandlockABI:  facts.landlockABI,
		DenyNetwork:  r.tier == OS && !s.spec.Network,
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

	sigHostFD := -1
	var sigInit, exitR, exitW *os.File
	closeSupervised := func() {
		if sigInit != nil {
			_ = sigInit.Close()
			sigInit = nil
		}
		if sigHostFD >= 0 {
			_ = syscall.Close(sigHostFD)
			sigHostFD = -1
		}
		if exitW != nil {
			_ = exitW.Close()
			exitW = nil
		}
		if exitR != nil {
			_ = exitR.Close()
			exitR = nil
		}
	}
	if supervised {
		fds, serr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if serr != nil {
			return fail(fmt.Errorf("sandbox: signal socket: %w", serr))
		}
		sigHostFD = fds[0]
		sigInit = os.NewFile(uintptr(fds[1]), "sandbox-sig-init")
		exitR, exitW, err = os.Pipe()
		if err != nil {
			closeSupervised()
			return fail(fmt.Errorf("sandbox: exit pipe: %w", err))
		}
		// launchInit prepends cfgR (3) and statusW (4).
		cmd.ExtraFiles = append(cmd.ExtraFiles, sigInit)
		cfg.SigFD = 4 + len(cmd.ExtraFiles)
		cmd.ExtraFiles = append(cmd.ExtraFiles, exitW)
		cfg.ExitFD = 4 + len(cmd.ExtraFiles)
	}
	// Born bounded: when PID 1 execs the payload directly, the init
	// itself is cloned straight into its cgroup; when Strong's PID-1
	// init stays alive to supervise the non-init payload, PID 1 remains
	// outside the payload's cgroup (so its Go runtime threads and heap
	// consume none of the payload's pids.max or memory.max) and clones
	// the payload stage straight into cgroupFD instead.
	var cgroupFD *os.File
	if b.cgroup != nil {
		cgroupFD, err = b.cgroup.OpenFD()
		if err != nil {
			closeSupervised()
			return fail(err)
		}
		if supervised {
			cmd.ExtraFiles = append(cmd.ExtraFiles, cgroupFD)
			cfg.PayloadCgroupFD = 4 + len(cmd.ExtraFiles)
		} else {
			cmd.SysProcAttr.UseCgroupFD = true
			cmd.SysProcAttr.CgroupFD = int(cgroupFD.Fd())
		}
	}
	started := func() error {
		if sigInit != nil {
			runtime.KeepAlive(sigInit)
			_ = sigInit.Close()
			sigInit = nil
		}
		if exitW != nil {
			runtime.KeepAlive(exitW)
			_ = exitW.Close()
			exitW = nil
		}
		if cgroupFD != nil {
			runtime.KeepAlive(cgroupFD)
			cgroupFD.Close()
			cgroupFD = nil
		}
		return nil
	}
	err = startInit(ctx, r.tier, cmd, &cfg, started, func() { _ = killRun(r, b, cmd.Process) })
	if sigInit != nil {
		_ = sigInit.Close()
		sigInit = nil
	}
	if exitW != nil {
		_ = exitW.Close()
		exitW = nil
	}
	if cgroupFD != nil {
		cgroupFD.Close() // a start that never ran started
	}
	if err != nil {
		closeSupervised()
		return fail(err)
	}
	s.mu.Lock()
	s.bounds = b
	s.mu.Unlock()
	s.sigMu.Lock()
	s.sigFD = sigHostFD
	s.sigMu.Unlock()
	s.cmd = cmd
	s.exitR = exitR
	s.row = r
	return nil
}

// world is the resolved shape of a run: the tree to pivot to (the
// Strong row only), the binds to place there, the OS row's allowlist
// over the same world at its host paths, and the entrypoint and
// working directory as the init sees them.
type world struct {
	root         string
	stageRoot    bool
	stageTargets []nslinux.StageTarget
	binds        []bind
	landlock     []nslinux.LandlockRule
	cmd          string
	workDir      string
}

// resolveWorld checks, before anything is cloned, that every stated
// intent has somewhere to land on row r: the spelling checks, the
// row's own refusals, then the shared bind resolution and single
// world-view entrypoint/workdir walk, mapped to the row's mechanism.
// Under a Root, the Strong row pivots to the tree (staging missing
// /proc, /dev, and targeted grant stubs on an in-memory tmpfs without
// mutating Root) and binds the grants and the rendezvous directory
// inside it; without a Root, it remounts the private host mount tree
// read-only except ReadWrite grants and the rendezvous directory and
// mounts the isolated read-only /proc and minimal /dev substrate. The
// OS row has no mount namespace, so it cannot present a tree at "/"
// (docs/specs/sandbox.md, "Root is world-restriction"): under a Root it
// allowlists the tree read/exec, the five basic /dev pseudo-devices
// read/write, ReadOnly grants read/exec, and ReadWrite grants and the
// rendezvous directory read/write (requiring a static ELF entrypoint
// via checkELF); without a Root it allowlists "/" read/exec with the
// same five /dev pseudo-devices and grant rules so the host view is
// readable and executable (dynamic executables and scripts load
// normally) while writes outside ReadWrite grants and the rendezvous
// directory remain denied. A failure is ErrUndeliverable: the host
// cannot do what was asked. landlockABI is the ABI the OS row's rights
// are spelled for.
func resolveWorld(spec Spec, r row, landlockABI int) (world, error) {
	if err := checkSpelling(spec); err != nil {
		return world{}, err
	}
	if err := r.refuses(spec); err != nil {
		return world{}, err
	}
	t, err := resolveTreeBinds(spec)
	if err != nil {
		return world{}, err
	}
	// The native-ABI rule is the Strong and OS rows': their guard
	// kills a foreign-ABI call, so a foreign entrypoint could not run
	// there; under a Root the OS row loads static entrypoints only.
	var checkEntry func(string) error
	switch r.tier {
	case Strong:
		checkEntry = func(p string) error { return checkELF(p, false) }
	case OS:
		checkEntry = func(p string) error { return checkELF(p, spec.Root != "") }
	}
	// A row without a mount namespace binds nothing: its read-write
	// grants and rendezvous directory are the host paths they already
	// are. The OS row allowlists them there instead.
	switch r.tier {
	case Strong:
		var (
			rootUnreadErr error
			stage         bool
			stageTargets  []nslinux.StageTarget
		)
		if t.root != "" {
			stage, stageTargets, rootUnreadErr, err = checkRootSubstrate(t, spec.Root)
			if err != nil {
				return world{}, err
			}
		}
		visitExec := func(cur string) error { return checkSubstrateExec(spec.Exec, cur) }
		visitWD := func(cur string) error { return checkSubstrateWorkDir("/", cur) }
		var substrateDirs []string
		if t.root != "" {
			substrateDirs = []string{"/proc", "/dev"}
		}
		if err := t.resolveExecAndWorkDir(spec, t.binds, substrateDirs, checkEntry, visitExec, visitWD); err != nil {
			return world{}, err
		}
		subRoot := "/"
		if t.root != "" {
			subRoot = t.root
		}
		bindsUnreadErr, err := checkLinuxSubstrateBinds(subRoot, t)
		if err != nil {
			return world{}, err
		}
		if rootUnreadErr != nil {
			return world{}, rootUnreadErr
		}
		if bindsUnreadErr != nil {
			return world{}, bindsUnreadErr
		}
		if err := t.checkUnread(); err != nil {
			return world{}, err
		}
		return world{
			root:         t.root,
			stageRoot:    stage,
			stageTargets: stageTargets,
			binds:        t.binds,
			cmd:          spec.Exec,
			workDir:      t.workDir,
		}, nil
	case OS:
		if err := t.resolveExecAndWorkDir(spec, nil, nil, checkEntry, nil, nil); err != nil {
			return world{}, err
		}
		if err := checkOSRootSubstrate(spec.Root, t); err != nil {
			return world{}, err
		}
		if err := t.checkUnread(); err != nil {
			return world{}, err
		}
		return world{
			root:     t.root,
			landlock: landlockRules(t.root, t.binds, landlockABI),
			cmd:      t.hostCmd,
			workDir:  t.hostWorkDir,
		}, nil
	default:
		if err := t.checkUnread(); err != nil {
			return world{}, err
		}
		return world{
			cmd:     spec.Exec,
			workDir: spec.WorkDir,
		}, nil
	}
}

func checkPlatformGrantTarget(source, target string) error {
	return checkSubstrateTreePath(fmt.Sprintf("grant %s (target %s)", source, target), target)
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
		return undeliverablef("%s overlaps Linux execution substrate /%s", what, sub)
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
			return undeliverablef("%s overlaps Linux execution substrate /proc and /dev", source)
		}
		if sub, ok := linuxSubstrateSubtree(rel); ok {
			return undeliverablef("%s overlaps Linux execution substrate /%s", source, sub)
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
			return undeliverableCause(err, "%s: %v", b.Source, err)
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
			return undeliverablef("workdir /%s lies beneath Linux execution substrate /%s", relWD, sub)
		}
	}
	return nil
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
		return nil, undeliverablef("root %s overlaps Linux execution substrate /proc and /dev", specRoot)
	}
	walkPath := specRoot
	if !filepath.IsAbs(walkPath) {
		wd, err := os.Getwd()
		if err != nil {
			return nil, undeliverableCause(err, "root %s: %v", specRoot, err)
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
		return nil, undeliverableCause(err, "root %s: %v", specRoot, err)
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

// checkRootSubstrate verifies that the Linux Strong row can mount the
// execution substrate (/proc and /dev) and any missing targeted grant
// stubs inside t.root without modifying t.root or colliding with t.root
// itself: t.root may not target "/", hop through /proc or /dev, or
// overlap /proc, /dev, or the five substrate devices; /proc and /dev in
// t.root must either be absent or real non-symlink directories; and
// whenever tmpfs staging is required (/proc absent, /dev absent, or
// missing targeted grants), t.root and every existing expanded ancestor
// directory in t.root must be readable so unsearchable/unreadable
// ancestors fail pre-clone as ErrUndeliverable.
func checkRootSubstrate(t treeWorld, specRoot string) (stageRoot bool, stageTargets []nslinux.StageTarget, rootUnreadErr, err error) {
	rootUnreadErr, err = checkLinuxRootSubstrate(specRoot, t)
	if err != nil {
		return false, nil, nil, err
	}
	if len(t.missingTargets) > 0 {
		stageRoot = true
		stageTargets = make([]nslinux.StageTarget, len(t.missingTargets))
		for i, mt := range t.missingTargets {
			stageTargets[i] = nslinux.StageTarget{Rel: mt.rel, Dir: mt.dir}
		}
	}
	for _, sub := range []string{"proc", "dev"} {
		fi, lerr := os.Lstat(filepath.Join(t.root, sub))
		switch {
		case errors.Is(lerr, os.ErrNotExist):
			stageRoot = true
		case lerr != nil:
			return false, nil, nil, undeliverableCause(lerr, "root /%s: %v", sub, lerr)
		case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
			return false, nil, nil, undeliverablef("root /%s is not a directory", sub)
		}
	}
	if stageRoot {
		f, oerr := os.Open(t.root)
		if oerr != nil {
			return false, nil, nil, undeliverableCause(oerr, "root %s cannot be read for substrate staging: %v", t.root, oerr)
		}
		_ = f.Close()
		checked := map[string]bool{t.root: true}
		for _, mt := range t.missingTargets {
			dir := t.root
			for _, seg := range strings.Split(mt.rel, "/") {
				if dir == mt.ancestor {
					break
				}
				dir = filepath.Join(dir, seg)
				if checked[dir] {
					continue
				}
				checked[dir] = true
				af, aerr := os.Open(dir)
				if aerr != nil {
					return false, nil, nil, undeliverableCause(aerr, "root %s cannot be read for target staging: %v", dir, aerr)
				}
				_ = af.Close()
			}
		}
	}
	return stageRoot, stageTargets, rootUnreadErr, nil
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
			return fmt.Errorf("cannot be read as an ELF image (%w); this row loads static ELF entrypoints from the tree only", err)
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
	var status ExitStatus
	var err error
	s.mu.Lock()
	cpuLimit := s.bounds.cpu
	s.mu.Unlock()
	if s.exitR != nil {
		waitErr := s.cmd.Wait()
		s.closeSigFD()
		var frame [16]byte
		n, _ := io.ReadFull(s.exitR, frame[:])
		_ = s.exitR.Close()
		switch {
		case n == len(frame) && frame[0] == 1:
			ws := syscall.WaitStatus(binary.LittleEndian.Uint32(frame[4:8]))
			status = exitStatusFromWaitStatus(ws)
			if frame[1] == 1 {
				own = time.Duration(binary.LittleEndian.Uint64(frame[8:16]))
			} else {
				ownErr = errors.New("payload CPU clock unavailable")
			}
		case n == len(frame) && frame[0] == 2:
			err = syscall.Errno(binary.LittleEndian.Uint32(frame[4:8]))
		default:
			ownErr = errors.New("init ended before payload exit report")
			initStatus, rerr := reaped(s.cmd, waitErr)
			switch {
			case rerr != nil:
				err = rerr
			case initStatus.Signaled:
				status = initStatus
			default:
				err = fmt.Errorf("sandbox: supervisor init exited (%d) without reporting payload status", initStatus.Code)
			}
		}
	} else {
		if cpuLimit > 0 {
			own, ownErr = zombieCPUTime(s.cmd.Process.Pid)
		}
		status, err = reaped(s.cmd, s.cmd.Wait())
	}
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

func (s *linuxSandbox) closeSigFD() {
	s.sigMu.Lock()
	if s.sigFD >= 0 {
		_ = syscall.Close(s.sigFD)
		s.sigFD = -1
		s.sigClosed = true
	}
	s.sigMu.Unlock()
}

func (s *linuxSandbox) Signal(sig os.Signal) error {
	if s.cmd == nil || s.cmd.Process == nil {
		return errors.New("sandbox: not started")
	}
	s.sigMu.Lock()
	sfd := s.sigFD
	closed := s.sigClosed
	s.sigMu.Unlock()
	if !closed && sfd < 0 {
		return s.cmd.Process.Signal(sig)
	}
	sysSig, ok := sig.(syscall.Signal)
	if !ok {
		return errors.New("os: unsupported signal type")
	}
	s.sigMu.Lock()
	defer s.sigMu.Unlock()
	if s.sigClosed || s.sigFD < 0 {
		return os.ErrProcessDone
	}
	var req [4]byte
	binary.LittleEndian.PutUint32(req[:], uint32(int32(sysSig)))
	for {
		_, err := syscall.Write(s.sigFD, req[:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
				return os.ErrProcessDone
			}
			return err
		}
		break
	}
	var resp [4]byte
	for {
		n, err := syscall.Read(s.sigFD, resp[:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, syscall.ECONNRESET) {
				return os.ErrProcessDone
			}
			return err
		}
		if n != len(resp) {
			return os.ErrProcessDone
		}
		errno := syscall.Errno(int32(binary.LittleEndian.Uint32(resp[:])))
		if errno == 0 {
			return nil
		}
		if errno == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return errno
	}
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
	if strong && !cfg.AsInit {
		return execPlan{
			Run: func(status *os.File) {
				runSupervisedInit(status, cfg)
			},
		}, nil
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
	markCloexecFrom(3)
	// Hand off pids.max to execPayload so it is written only after
	// runtime.LockOSThread and prepareExec heap allocations complete:
	// from that write to execve nothing forks or spawns a thread.
	handoffPids := pidsMax
	pidsMax = nil
	return execPlan{
		Cmd:         cfg.Cmd,
		Args:        cfg.Args,
		Env:         cfg.Env,
		Rlimits:     cfg.LateRlimits,
		pidsMaxFile: handoffPids,
		pidsMax:     cfg.PidsMax,
	}, nil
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
// Under a Root: when Root lacks /proc or /dev or carries missing
// targeted grant mountpoints (cfg.StageRoot), nslinux.StageRoot
// overmounts Root with an in-memory tmpfs carrying binds of Root's
// entries (recursively expanding only existing ancestor directories of
// missing targets), synthesized skeleton directories and mountpoint
// stubs, plus empty /proc and /dev mountpoints; every bind — grants and
// the rendezvous directory — lands on its canonical target in the tree;
// nslinux.MountSubstrate mounts the read-only /dev pseudo-devices and
// read-only PID-namespace /proc; the tree is pivoted to "/"; and
// nslinux.RemountHostReadOnly remounts the pivoted mount namespace
// read-only and nodev throughout (covering "/", staged skeleton dirs
// and Root binds, unstaged Root submounts, and ReadOnly grants and
// their submounts while keeping ReadWrite grants and RuntimeDir
// writable and skipping /proc, /dev, autofs, covered mounts, and
// other-user-barred submounts). The tree on disk is never written:
// staging and pivot write nothing into Root.
// Without a Root: writable binds (ReadWrite grants and RuntimeDir) are
// self-bound at their canonical host targets, the rest of the private
// host mount tree is remounted read-only and nodev throughout via
// nslinux.RemountHostReadOnly, and nslinux.MountSubstrate("/") mounts
// the sandbox's own read-only PID-namespace /proc and minimal read-only
// /dev over "/".
func isBindRaceErr(err error) bool {
	return errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, syscall.ELOOP) ||
		errors.Is(err, syscall.EISDIR)
}

func composeWorld(cfg initConfig) error {
	if cfg.Root == "" {
		var writable []string
		for _, b := range cfg.Binds {
			src := b.hostSource()
			if b.ReadOnly {
				if _, err := os.Stat(src); err != nil {
					if isBindRaceErr(err) {
						return intentError{err}
					}
					return err
				}
				continue
			}
			if err := nslinux.BindMountNoFollowInRoot(src, "/", strings.TrimPrefix(b.Target, "/")); err != nil {
				if isBindRaceErr(err) {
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
		if err := nslinux.StageRoot(cfg.Root, cfg.StageTargets); err != nil {
			if isBindRaceErr(err) {
				return intentError{err}
			}
			return err
		}
	}
	var writable, readOnly []string
	for _, b := range cfg.Binds {
		rel, err := filepath.Rel(cfg.Root, b.Target)
		if err != nil {
			return fmt.Errorf("bind target %s: %w", b.Target, err)
		}
		relSlash := filepath.ToSlash(rel)
		if err := nslinux.BindMountNoFollowInRoot(b.hostSource(), cfg.Root, relSlash); err != nil {
			// A source or target gone or swapped since the parent
			// resolved it is the intent with nowhere to land, not
			// the mechanism failing.
			if isBindRaceErr(err) {
				return intentError{err}
			}
			return err
		}
		pivoted := filepath.Join("/", relSlash)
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

const (
	stageSupReadyFD  = 5
	stageWorldDoneFD = 6
	stageBarrierFD   = 7
	stageExecAckFD   = 8

	envSupervisorChild = "_SANDBOX_SUPERVISOR_CHILD"
	envSupervisorFDs   = "_SANDBOX_SUPERVISOR_FDS"
	minRelocatedFD     = stageExecAckFD + 1 // strictly above fixed 0..8 stage slots
	direntNameStart    = 19                 // offsetof(linux_dirent64, d_name) across Linux UAPI
)

func initStageEnv(hasStatus bool) []string {
	env := []string{envInit + "=2", envInitFD + "=3"}
	if hasStatus {
		env = append(env, envStatusFD+"=4")
	}
	return env
}

func supervisorExecEnv(childPid, sigFD, exitFD, supReadyW, worldDoneR, barrierW, execAckR int) []string {
	return []string{
		envInit + "=2",
		envSupervisorChild + "=" + strconv.Itoa(childPid),
		envSupervisorFDs + "=" + fmt.Sprintf("%d,%d,%d,%d,%d,%d", sigFD, exitFD, supReadyW, worldDoneR, barrierW, execAckR),
	}
}

func parseSupervisorFDs(raw string) (sigFD, exitFD, supReadyW, worldDoneR, barrierW, execAckR int, ok bool) {
	parts := strings.Split(raw, ",")
	if len(parts) != 6 {
		return 0, 0, 0, 0, 0, 0, false
	}
	var vals [6]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			return 0, 0, 0, 0, 0, 0, false
		}
		vals[i] = v
	}
	if vals[2] <= 2 || vals[3] <= 2 || vals[4] <= 2 || vals[5] <= 2 {
		return 0, 0, 0, 0, 0, 0, false
	}
	return vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], true
}

// runStage dispatches the two roles that re-exec under _SANDBOX_INIT=2
// on supervised Linux Strong:
//   - When envSupervisorChild is set, PID 1 has already dropped all
//     capabilities, installed strongSeccompPolicy, and execed itself so
//     the kernel's de_thread replaced every pre-hardening runtime/cgo
//     thread with a zero-capability image; runSupervisorLoop seals
//     dumpable=0 and supervises the payload until exit.
//   - Otherwise, runPayloadStage executes in the non-init payload
//     process (PID > 1, born into its own session and into the
//     payload's cgroup), composes and pivots the shared mount namespace
//     once PID 1 has finished loading its host interpreter, and applies
//     the payload's working directory, capability drop, seccomp filter,
//     cgroup pids.max, and per-process rlimits immediately before
//     execing the target payload.
func runStage() {
	if childStr := os.Getenv(envSupervisorChild); childStr != "" {
		childPid, err := strconv.Atoi(childStr)
		if err != nil || childPid <= 1 {
			rawExit(127)
		}
		runSupervisorLoop(childPid)
		rawExit(127)
	}
	runPayloadStage()
}

func runPayloadStage() {
	for _, fd := range []int{stageSupReadyFD, stageWorldDoneFD, stageBarrierFD, stageExecAckFD} {
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
	}
	status := statusPipe()

	cfg, err := readInitConfig[initConfig]()
	if err != nil {
		for _, fd := range []int{stageSupReadyFD, stageWorldDoneFD, stageBarrierFD, stageExecAckFD} {
			_ = syscall.Close(fd)
		}
		if status != nil {
			_, _ = status.WriteString(formatStatusFailure(statusApplyFailed, err.Error(), err))
			_ = status.Close()
		}
		rawExit(127)
	}

	var pidsMax *os.File
	worldOpen, barrierOpen, ackOpen := true, true, true
	closeStageFDs := func() {
		if pidsMax != nil {
			_ = pidsMax.Close()
			pidsMax = nil
		}
		if worldOpen {
			_ = syscall.Close(stageWorldDoneFD)
			worldOpen = false
		}
		if barrierOpen {
			_ = syscall.Close(stageBarrierFD)
			barrierOpen = false
		}
		if ackOpen {
			_ = syscall.Close(stageExecAckFD)
			ackOpen = false
		}
	}
	failStage := func(ferr error) {
		closeStageFDs()
		if status != nil {
			var intent intentError
			if errors.As(ferr, &intent) {
				_, _ = status.WriteString(formatStatusFailure(statusFailed, ferr.Error(), ferr))
			} else {
				_, _ = status.WriteString(formatStatusFailure(statusApplyFailed, ferr.Error(), ferr))
			}
			_ = status.Close()
		} else {
			fmt.Fprintln(os.Stderr, "sandbox-init:", ferr)
		}
		rawExit(127)
	}

	_ = unix.Chdir("/")
	var supBuf [1]byte
	var sn int
	for {
		var rerr error
		sn, rerr = syscall.Read(stageSupReadyFD, supBuf[:])
		if !errors.Is(rerr, syscall.EINTR) {
			break
		}
	}
	_ = syscall.Close(stageSupReadyFD)
	if sn != 1 || supBuf[0] != 'S' {
		closeStageFDs()
		if status != nil {
			_ = status.Close()
		}
		rawExit(127)
	}

	if cfg.Hostname != "" {
		if err := syscall.Sethostname([]byte(cfg.Hostname)); err != nil {
			failStage(fmt.Errorf("sethostname: %w", err))
		}
	}
	if err := nslinux.PrivatizeMounts(); err != nil {
		failStage(err)
	}
	if cfg.PidsMaxFile != "" {
		pidsMax, err = nslinux.OpenDetachedWrite(cfg.PidsMaxFile)
		if err != nil {
			failStage(fmt.Errorf("process bound: %w", err))
		}
	}
	if err := composeWorld(cfg); err != nil {
		failStage(err)
	}

	worldTag := "N"
	if cfg.MeasureCPU {
		worldTag = "C"
	}
	if err := writeStatusFD(stageWorldDoneFD, worldTag); err != nil {
		failStage(fmt.Errorf("stage world ack: %w", err))
	}
	worldOpen = false
	_ = syscall.Close(stageWorldDoneFD)

	var barrierFrame [9]byte
	gn := 0
	for gn < len(barrierFrame) {
		n, rerr := syscall.Read(stageBarrierFD, barrierFrame[gn:])
		if errors.Is(rerr, syscall.EINTR) {
			continue
		}
		if n > 0 {
			gn += n
		}
		if rerr != nil || n == 0 {
			break
		}
	}
	barrierOpen = false
	_ = syscall.Close(stageBarrierFD)
	if gn == 0 {
		closeStageFDs()
		if status != nil {
			_ = status.Close()
		}
		rawExit(127)
	}
	if gn != len(barrierFrame) || barrierFrame[0] != 'G' {
		failStage(errors.New("supervisor failed after world composition"))
	}
	initTasks := binary.LittleEndian.Uint64(barrierFrame[1:9])

	if err := unix.Chdir("/"); err != nil {
		failStage(fmt.Errorf("chdir /: %w", err))
	}
	if cfg.WorkDir != "" {
		if err := syscall.Chdir(cfg.WorkDir); err != nil {
			failStage(intentError{fmt.Errorf("chdir %s: %w", cfg.WorkDir, err)})
		}
	}
	if err := rlimit.Set(cfg.Rlimits); err != nil {
		failStage(intentError{err})
	}
	if err := nslinux.DropAllCapabilities(); err != nil {
		failStage(err)
	}
	if err := harden(strongSeccompPolicy); err != nil {
		failStage(err)
	}
	markCloexecFrom(3)
	handoffPids := pidsMax
	pidsMax = nil
	execPayload(status, execPlan{
		Cmd:         cfg.Cmd,
		Args:        cfg.Args,
		Env:         cfg.Env,
		Rlimits:     adjustSupervisedLateRlimits(cfg.LateRlimits, initTasks),
		pidsMaxFile: handoffPids,
		pidsMax:     cfg.PidsMax,
		execAckFD:   stageExecAckFD,
	})
}

type kernelSigaction struct {
	handler  uintptr
	flags    uintptr
	restorer uintptr
	mask     uint64
}

// resetSupervisorSignals restores SIG_DFL across PID 1's catchable
// signals (with SIGPIPE set to SIG_IGN) while preserving Go's SIGURG
// scheduler preemption handler and NPTL's real-time signals 32..33.
// With SIG_DFL restored in kernel space, Linux's PID-namespace
// SIGNAL_UNKILLABLE drops every intra-namespace fatal or stop signal
// regardless of delivery syscall or si_code (including rt_sigqueueinfo
// and pidfd_send_signal SI_QUEUE) without spawning os/signal threads.
func resetSupervisorSignals() {
	const (
		sigDfl = uintptr(0)
		sigIgn = uintptr(1)
		maxSig = 64
	)
	for n := 1; n <= maxSig; n++ {
		sig := syscall.Signal(n)
		if sig == syscall.SIGKILL || sig == syscall.SIGSTOP || sig == syscall.SIGURG || n == 32 || n == 33 {
			continue
		}
		h := sigDfl
		if sig == syscall.SIGPIPE {
			h = sigIgn
		}
		sa := kernelSigaction{handler: h}
		_, _, _ = unix.Syscall6(
			unix.SYS_RT_SIGACTION,
			uintptr(n),
			uintptr(unsafe.Pointer(&sa)),
			0,
			unsafe.Sizeof(sa.mask),
			0,
			0,
		)
		runtime.KeepAlive(&sa)
	}
}

func dupFDHigh(fd int) (int, error) {
	if nfd, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 64); err == nil {
		return nfd, nil
	}
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, minRelocatedFD)
}

func moveRawFDHigh(fd int) (int, error) {
	if fd <= 0 {
		return -1, nil
	}
	nfd, err := dupFDHigh(fd)
	if err != nil {
		return -1, err
	}
	_ = syscall.Close(fd)
	return nfd, nil
}

// markCloexecFrom sets FD_CLOEXEC on every open descriptor >= minFD so
// stray non-CLOEXEC descriptors inherited from the host caller never
// leak across execve into the supervisor or into the sandboxed payload.
func markCloexecFrom(minFD int) {
	if minFD < 3 {
		minFD = 3
	}
	if err := unix.CloseRange(uint(minFD), ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err == nil {
		return
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, ent := range ents {
		fd, cerr := strconv.Atoi(ent.Name())
		if cerr != nil || fd < minFD {
			continue
		}
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
	}
}

func moveFileHigh(f *os.File) (int, error) {
	if f == nil {
		return -1, nil
	}
	nfd, err := dupFDHigh(int(f.Fd()))
	_ = f.Close()
	if err != nil {
		return -1, err
	}
	return nfd, nil
}

func countTasksAt(dir string) (uint64, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	if len(ents) == 0 {
		return 0, errors.New("empty task directory")
	}
	return uint64(len(ents)), nil
}

func adjustSupervisedLateRlimits(lims []rlimit.Limit, initTasks uint64) []rlimit.Limit {
	if len(lims) == 0 || initTasks == 0 {
		return lims
	}
	out := make([]rlimit.Limit, len(lims))
	copy(out, lims)
	for i := range out {
		if out[i].Resource == unix.RLIMIT_NPROC {
			if out[i].Cur <= ^uint64(0)-initTasks {
				out[i].Cur += initTasks
			} else {
				out[i].Cur = ^uint64(0)
			}
			if out[i].Max <= ^uint64(0)-initTasks {
				out[i].Max += initTasks
			} else {
				out[i].Max = ^uint64(0)
			}
		}
	}
	return out
}

func writeStatusFD(fd int, msg string) error {
	if fd < 0 {
		return nil
	}
	data := []byte(msg)
	for len(data) > 0 {
		n, err := syscall.Write(fd, data)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func rebindStdioToNull(nullFD int) error {
	if nullFD < 0 {
		return errors.New("invalid /dev/null descriptor")
	}
	defer syscall.Close(nullFD)
	for fd := 0; fd <= 2; fd++ {
		if err := unix.Dup2(nullFD, fd); err != nil {
			return err
		}
	}
	return nil
}

func warmSupervisorWorkerPool() {
	const workers = 3
	prev := runtime.GOMAXPROCS(workers + 1)
	var locked, done sync.WaitGroup
	release := make(chan struct{})
	locked.Add(workers)
	done.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer done.Done()
			runtime.LockOSThread()
			locked.Done()
			<-release
			runtime.UnlockOSThread()
		}()
	}
	locked.Wait()
	close(release)
	done.Wait()
	if prev > 2 {
		runtime.GOMAXPROCS(prev)
	} else {
		runtime.GOMAXPROCS(2)
	}
}

func serveSupervisedSignals(sigFD, childPid int, childMu *sync.Mutex, childReaped *bool, ready chan<- struct{}) {
	if ready != nil {
		close(ready)
	}
	if sigFD < 0 {
		return
	}
	var req [4]byte
	var resp [4]byte
	for {
		n, err := syscall.Read(sigFD, req[:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || n != len(req) {
			return
		}
		sig := syscall.Signal(int32(binary.LittleEndian.Uint32(req[:])))
		var resErrno syscall.Errno
		childMu.Lock()
		if *childReaped {
			resErrno = syscall.ESRCH
		} else if kerr := syscall.Kill(childPid, sig); kerr != nil {
			if e, ok := kerr.(syscall.Errno); ok {
				resErrno = e
			} else {
				resErrno = syscall.EINVAL
			}
		}
		childMu.Unlock()
		binary.LittleEndian.PutUint32(resp[:], uint32(int32(resErrno)))
		for {
			_, werr := syscall.Write(sigFD, resp[:])
			if errors.Is(werr, syscall.EINTR) {
				continue
			}
			if werr != nil {
				return
			}
			break
		}
	}
}

func exitCodeFromChildWait(ws syscall.WaitStatus) int {
	if ws.Exited() && ws.ExitStatus() != 0 {
		return ws.ExitStatus()
	}
	if ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 127
}

func reapSpecificChild(childPid int) (syscall.WaitStatus, bool) {
	if childPid <= 0 {
		return 0, false
	}
	var ws syscall.WaitStatus
	for {
		wpid, werr := syscall.Wait4(childPid, &ws, syscall.WALL, nil)
		if errors.Is(werr, syscall.EINTR) {
			continue
		}
		return ws, werr == nil && wpid == childPid
	}
}

type rawFDWriter int

func (w rawFDWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n, err := syscall.Write(int(w), p)
		if n > 0 {
			written += n
			p = p[n:]
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func rawCloexecPipe() (int, int, error) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return -1, -1, err
	}
	return p[0], p[1], nil
}

// runSupervisedInit runs in PID 1 (_SANDBOX_INIT=1) on supervised Strong:
// it spawns stage-2 PID 2 into its own session and into the payload's
// cgroup while PID 2 still holds namespace capabilities to compose and
// pivot the world, streams cfg to PID 2, detaches PID 1's stdio to
// /dev/null, drops all capabilities and installs strongSeccompPolicy on
// PID 1, and execs /proc/self/exe into runSupervisorLoop (passing its
// existing relocated pipe descriptors in envSupervisorFDs without
// Dup2ing over any Go runtime descriptor) so kernel de_thread replaces
// every pre-hardening runtime/cgo thread with a zero-capability
// supervisor process before PID 2 pivots root.
func runSupervisedInit(status *os.File, cfg initConfig) {
	statusFD, statusMoveErr := moveFileHigh(status)
	if statusMoveErr != nil {
		fmt.Fprintln(os.Stderr, "sandbox-init: relocate status fd:", statusMoveErr)
		rawExit(127)
	}
	sigFD, sigMoveErr := moveRawFDHigh(cfg.SigFD)
	exitFD, exitMoveErr := moveRawFDHigh(cfg.ExitFD)
	cgroupFD, cgMoveErr := moveRawFDHigh(cfg.PayloadCgroupFD)
	nullFD := -1

	abortInit := func(prefix, msg string, cause error, childPid int, killChild bool) {
		code := 127
		if childPid > 0 {
			if killChild {
				_ = syscall.Kill(childPid, syscall.SIGKILL)
			}
			if ws, ok := reapSpecificChild(childPid); ok && !killChild {
				code = exitCodeFromChildWait(ws)
			}
		}
		if prefix != "" && statusFD >= 0 {
			_ = writeStatusFD(statusFD, formatStatusFailure(prefix, msg, cause))
		}
		for _, fd := range []int{statusFD, sigFD, exitFD, cgroupFD, nullFD} {
			if fd > 0 {
				_ = syscall.Close(fd)
			}
		}
		rawExit(code)
	}
	for _, merr := range []error{sigMoveErr, exitMoveErr, cgMoveErr} {
		if merr != nil {
			abortInit(statusApplyFailed, fmt.Sprintf("relocate init fd: %v", merr), merr, 0, false)
		}
	}

	nullRaw, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		abortInit(statusApplyFailed, fmt.Sprintf("open /dev/null: %v", err), err, 0, false)
	}
	nullFD, err = moveRawFDHigh(nullRaw)
	if err != nil {
		_ = syscall.Close(nullRaw)
		abortInit(statusApplyFailed, fmt.Sprintf("relocate /dev/null fd: %v", err), err, 0, false)
	}

	stageCfgR, stageCfgW, err := rawCloexecPipe()
	if err != nil {
		abortInit(statusApplyFailed, fmt.Sprintf("stage config pipe: %v", err), err, 0, false)
	}
	supReadyR, supReadyW, err := rawCloexecPipe()
	if err != nil {
		_ = syscall.Close(stageCfgR)
		_ = syscall.Close(stageCfgW)
		abortInit(statusApplyFailed, fmt.Sprintf("stage ready pipe: %v", err), err, 0, false)
	}
	worldDoneR, worldDoneW, err := rawCloexecPipe()
	if err != nil {
		_ = syscall.Close(stageCfgR)
		_ = syscall.Close(stageCfgW)
		_ = syscall.Close(supReadyR)
		_ = syscall.Close(supReadyW)
		abortInit(statusApplyFailed, fmt.Sprintf("stage world pipe: %v", err), err, 0, false)
	}
	barrierR, barrierW, err := rawCloexecPipe()
	if err != nil {
		_ = syscall.Close(stageCfgR)
		_ = syscall.Close(stageCfgW)
		_ = syscall.Close(supReadyR)
		_ = syscall.Close(supReadyW)
		_ = syscall.Close(worldDoneR)
		_ = syscall.Close(worldDoneW)
		abortInit(statusApplyFailed, fmt.Sprintf("stage barrier pipe: %v", err), err, 0, false)
	}
	execAckR, execAckW, err := rawCloexecPipe()
	if err != nil {
		_ = syscall.Close(stageCfgR)
		_ = syscall.Close(stageCfgW)
		_ = syscall.Close(supReadyR)
		_ = syscall.Close(supReadyW)
		_ = syscall.Close(worldDoneR)
		_ = syscall.Close(worldDoneW)
		_ = syscall.Close(barrierR)
		_ = syscall.Close(barrierW)
		abortInit(statusApplyFailed, fmt.Sprintf("stage exec-ack pipe: %v", err), err, 0, false)
	}

	hasStatus := statusFD >= 0
	slot4 := uintptr(nullFD)
	if hasStatus {
		slot4 = uintptr(statusFD)
	}
	files := []uintptr{
		0, 1, 2,
		uintptr(stageCfgR),
		slot4,
		uintptr(supReadyR),
		uintptr(worldDoneW),
		uintptr(barrierR),
		uintptr(execAckW),
	}
	sysAttr := &syscall.SysProcAttr{Setsid: true}
	if cgroupFD > 0 {
		sysAttr.UseCgroupFD = true
		sysAttr.CgroupFD = cgroupFD
	}
	childPid, err := syscall.ForkExec("/proc/self/exe", []string{os.Args[0]}, &syscall.ProcAttr{
		Env:   initStageEnv(hasStatus),
		Files: files,
		Sys:   sysAttr,
	})
	_ = syscall.Close(stageCfgR)
	_ = syscall.Close(supReadyR)
	_ = syscall.Close(worldDoneW)
	_ = syscall.Close(barrierR)
	_ = syscall.Close(execAckW)
	if cgroupFD > 0 {
		_ = syscall.Close(cgroupFD)
		cgroupFD = -1
	}
	if err != nil {
		_ = syscall.Close(stageCfgW)
		_ = syscall.Close(supReadyW)
		_ = syscall.Close(worldDoneR)
		_ = syscall.Close(barrierW)
		_ = syscall.Close(execAckR)
		abortInit(statusApplyFailed, fmt.Sprintf("stage init: %v", err), err, 0, false)
	}

	supReadyWFD, err1 := moveRawFDHigh(supReadyW)
	if err1 != nil {
		_ = syscall.Close(supReadyW)
	}
	worldDoneRFD, err2 := moveRawFDHigh(worldDoneR)
	if err2 != nil {
		_ = syscall.Close(worldDoneR)
	}
	barrierWFD, err3 := moveRawFDHigh(barrierW)
	if err3 != nil {
		_ = syscall.Close(barrierW)
	}
	execAckRFD, err4 := moveRawFDHigh(execAckR)
	if err4 != nil {
		_ = syscall.Close(execAckR)
	}
	closeSupPipes := func() {
		for _, fd := range []int{supReadyWFD, worldDoneRFD, barrierWFD, execAckRFD} {
			if fd > 0 {
				_ = syscall.Close(fd)
			}
		}
	}
	for _, merr := range []error{err1, err2, err3, err4} {
		if merr != nil {
			_ = syscall.Close(stageCfgW)
			closeSupPipes()
			abortInit(statusApplyFailed, fmt.Sprintf("relocate stage pipe: %v", merr), merr, childPid, true)
		}
	}

	encErr := json.NewEncoder(rawFDWriter(stageCfgW)).Encode(&cfg)
	_ = syscall.Close(stageCfgW)
	if encErr != nil {
		closeSupPipes()
		if errors.Is(encErr, syscall.EPIPE) {
			abortInit("", "", nil, childPid, false)
		}
		abortInit(statusApplyFailed, fmt.Sprintf("write stage config: %v", encErr), encErr, childPid, true)
	}

	rebindFD := nullFD
	nullFD = -1
	if err := rebindStdioToNull(rebindFD); err != nil {
		closeSupPipes()
		abortInit(statusApplyFailed, fmt.Sprintf("rebind stdio: %v", err), err, childPid, true)
	}
	if err := unix.Chdir("/"); err != nil {
		closeSupPipes()
		abortInit(statusApplyFailed, fmt.Sprintf("chdir /: %v", err), err, childPid, true)
	}
	markCloexecFrom(3)
	if err := nslinux.DropAllCapabilities(); err != nil {
		closeSupPipes()
		abortInit(statusApplyFailed, err.Error(), err, childPid, true)
	}
	if err := harden(strongSeccompPolicy); err != nil {
		closeSupPipes()
		abortInit(statusApplyFailed, err.Error(), err, childPid, true)
	}

	// Clear FD_CLOEXEC strictly on the supervisor's own descriptors at
	// their existing numbers so zero Go runtime descriptors (such as
	// epoll or netpoll eventfd) are ever touched or overwritten before
	// kernel execve tears down sibling runtime threads.
	for _, fd := range []int{sigFD, exitFD, supReadyWFD, worldDoneRFD, barrierWFD, execAckRFD} {
		if fd <= 0 {
			continue
		}
		if _, ferr := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); ferr != nil {
			closeSupPipes()
			abortInit(statusApplyFailed, fmt.Sprintf("keep supervisor fd: %v", ferr), ferr, childPid, true)
		}
	}
	supEnv := supervisorExecEnv(childPid, sigFD, exitFD, supReadyWFD, worldDoneRFD, barrierWFD, execAckRFD)
	supArgv := []string{os.Args[0]}
	// statusFD remains FD_CLOEXEC, closing automatically on exec so
	// stage-2 PID 2 becomes the sole holder of statusW.
	execErr := syscall.Exec("/proc/self/exe", supArgv, supEnv)
	closeSupPipes()
	_ = syscall.Kill(childPid, syscall.SIGKILL)
	_, _ = reapSpecificChild(childPid)
	_ = writeStatusFD(statusFD, formatStatusFailure(statusApplyFailed, fmt.Sprintf("exec supervisor: %v", execErr), execErr))
	_ = syscall.Close(statusFD)
	rawExit(127)
}

func runSupervisorLoop(childPid int) {
	sigFD, exitFD, supReadyW, worldDoneR, barrierW, execAckR, ok := parseSupervisorFDs(os.Getenv(envSupervisorFDs))
	if !ok {
		rawExit(127)
	}
	for _, fd := range []int{sigFD, exitFD, supReadyW, worldDoneR, barrierW, execAckR} {
		if fd > 0 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
		}
	}

	abortSupervisor := func(sendAbort bool) {
		if sendAbort && barrierW > 0 {
			_ = writeStatusFD(barrierW, "X")
		}
		for _, fd := range []int{supReadyW, worldDoneR, barrierW, execAckR, sigFD, exitFD} {
			if fd > 0 {
				_ = syscall.Close(fd)
			}
		}
		ws, ok := reapSpecificChild(childPid)
		if ok {
			rawExit(exitCodeFromChildWait(ws))
		}
		rawExit(127)
	}

	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		abortSupervisor(false)
	}
	resetSupervisorSignals()
	if err := unix.Chdir("/"); err != nil {
		abortSupervisor(false)
	}

	if err := writeStatusFD(supReadyW, "S"); err != nil {
		abortSupervisor(false)
	}
	_ = syscall.Close(supReadyW)
	supReadyW = -1

	var worldBuf [1]byte
	var wn int
	for {
		var rerr error
		wn, rerr = syscall.Read(worldDoneR, worldBuf[:])
		if !errors.Is(rerr, syscall.EINTR) {
			break
		}
	}
	_ = syscall.Close(worldDoneR)
	worldDoneR = -1
	if wn != 1 || (worldBuf[0] != 'N' && worldBuf[0] != 'C') {
		abortSupervisor(false)
	}

	measureCPU := worldBuf[0] == 'C'
	procFD := -1
	if measureCPU {
		pfd, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			abortSupervisor(true)
		}
		procFD, err = moveRawFDHigh(pfd)
		if err != nil {
			_ = syscall.Close(pfd)
			abortSupervisor(true)
		}
	}

	warmSupervisorWorkerPool()
	var childMu sync.Mutex
	childReaped := false
	sigReady := make(chan struct{})
	go serveSupervisedSignals(sigFD, childPid, &childMu, &childReaped, sigReady)
	<-sigReady

	debug.SetGCPercent(-1)
	runtime.GOMAXPROCS(1)

	initTasks, err := countTasksAt("/proc/self/task")
	if err != nil {
		if procFD >= 0 {
			_ = syscall.Close(procFD)
		}
		abortSupervisor(true)
	}

	var releaseFrame [9]byte
	releaseFrame[0] = 'G'
	binary.LittleEndian.PutUint64(releaseFrame[1:9], initTasks)
	if err := writeStatusFD(barrierW, string(releaseFrame[:])); err != nil {
		if procFD >= 0 {
			_ = syscall.Close(procFD)
		}
		abortSupervisor(false)
	}
	_ = syscall.Close(barrierW)
	barrierW = -1

	var ackBuf [1]byte
	var an int
	for {
		var rerr error
		an, rerr = syscall.Read(execAckR, ackBuf[:])
		if !errors.Is(rerr, syscall.EINTR) {
			break
		}
	}
	_ = syscall.Close(execAckR)
	execAckR = -1
	if an != 1 || ackBuf[0] != 'E' {
		if procFD >= 0 {
			_ = syscall.Close(procFD)
		}
		abortSupervisor(false)
	}

	ws, ownCPU, hasCPU, waitErr := reapSupervisedTree(childPid, measureCPU, procFD, &childMu, &childReaped)
	if procFD >= 0 {
		_ = syscall.Close(procFD)
	}
	if sigFD >= 0 {
		_ = syscall.Close(sigFD)
	}

	if exitFD > 0 {
		var frame [16]byte
		if waitErr != nil {
			frame[0] = 2
			var errno syscall.Errno
			if errors.As(waitErr, &errno) {
				binary.LittleEndian.PutUint32(frame[4:8], uint32(errno))
			} else {
				binary.LittleEndian.PutUint32(frame[4:8], uint32(syscall.ECHILD))
			}
		} else {
			frame[0] = 1
			if hasCPU {
				frame[1] = 1
				binary.LittleEndian.PutUint64(frame[8:16], uint64(ownCPU.Nanoseconds()))
			}
			binary.LittleEndian.PutUint32(frame[4:8], uint32(ws))
		}
		for rem := frame[:]; len(rem) > 0; {
			n, werr := syscall.Write(exitFD, rem)
			if errors.Is(werr, syscall.EINTR) {
				continue
			}
			if werr != nil {
				break
			}
			rem = rem[n:]
		}
		_ = syscall.Close(exitFD)
	}
	if waitErr != nil {
		rawExit(127)
	}
	if ws.Exited() && ws.ExitStatus() == 0 {
		rawExit(0)
	}
	rawExit(exitCodeFromChildWait(ws))
}

func reapSupervisedTree(childPid int, measureCPU bool, procFD int, childMu *sync.Mutex, childReaped *bool) (syscall.WaitStatus, time.Duration, bool, error) {
	if !measureCPU {
		for {
			var ws syscall.WaitStatus
			wpid, werr := syscall.Wait4(-1, &ws, syscall.WALL, nil)
			if errors.Is(werr, syscall.EINTR) {
				continue
			}
			if werr != nil {
				return 0, 0, false, werr
			}
			if wpid == childPid && (ws.Exited() || ws.Signaled()) {
				childMu.Lock()
				*childReaped = true
				childMu.Unlock()
				return ws, 0, false, nil
			}
		}
	}

	for {
		var allInfo unix.Siginfo
		if err := unix.Waitid(unix.P_ALL, 0, &allInfo, unix.WEXITED|unix.WNOWAIT|unix.WALL, nil); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, 0, false, err
		}
		var childInfo unix.Siginfo
		if err := unix.Waitid(unix.P_PID, childPid, &childInfo, unix.WEXITED|unix.WNOWAIT|unix.WNOHANG|unix.WALL, nil); err == nil && childInfo.Signo != 0 {
			var ownCPU time.Duration
			hasCPU := false
			var ts unix.Timespec
			if err := unix.ClockGettime(processCPUClock(childPid), &ts); err == nil {
				ownCPU = time.Duration(ts.Nano())
				hasCPU = true
			}
			for {
				var ws syscall.WaitStatus
				_, werr := syscall.Wait4(childPid, &ws, syscall.WALL, nil)
				if errors.Is(werr, syscall.EINTR) {
					continue
				}
				childMu.Lock()
				*childReaped = true
				childMu.Unlock()
				return ws, ownCPU, hasCPU, werr
			}
		}
		reapNonTargetZombies(childPid, procFD)
	}
}

func parsePositiveDecimalBytes(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	n := 0
	const maxInt = int(^uint(0) >> 1)
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		d := int(c - '0')
		if n > (maxInt-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, n > 0
}

func reapNonTargetZombies(childPid, procFD int) {
	if procFD < 0 {
		return
	}
	if _, err := unix.Seek(procFD, 0, io.SeekStart); err != nil {
		return
	}
	var buf [4096]byte
	for {
		n, err := unix.ReadDirent(procFD, buf[:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || n <= 0 {
			return
		}
		rem := buf[:n]
		for len(rem) >= direntNameStart {
			reclen := int(binary.NativeEndian.Uint16(rem[16:18]))
			if reclen < direntNameStart || reclen > len(rem) {
				break
			}
			if binary.NativeEndian.Uint64(rem[0:8]) != 0 {
				nameField := rem[direntNameStart:reclen]
				if nul := bytes.IndexByte(nameField, 0); nul > 0 {
					if pid, ok := parsePositiveDecimalBytes(nameField[:nul]); ok && pid > 1 && pid != childPid {
						var ws syscall.WaitStatus
						for {
							_, werr := syscall.Wait4(pid, &ws, syscall.WNOHANG|syscall.WALL, nil)
							if !errors.Is(werr, syscall.EINTR) {
								break
							}
						}
					}
				}
			}
			rem = rem[reclen:]
		}
	}
}
