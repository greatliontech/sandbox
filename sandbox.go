// Package sandbox launches a single process in an OS-enforced sandbox.
//
// It is deliberately create-only: it always creates a fresh isolated
// environment and execs one process into it. It never joins an existing
// sandbox (no "exec into a running container"). That restriction is what keeps
// it 100% pure Go on every platform — the single-threaded setns constraint that
// forces cgo in full container runtimes only applies to *joining* namespaces,
// never to *creating* them at clone time.
//
// The package exposes one cross-platform contract; each GOOS provides the
// strongest mechanism it can and reports the isolation tier actually achieved
// via Sandbox.Tier, so a caller is never silently handed a weaker guarantee
// than it asked for (see Spec.MinTier).
//
// Re-exec: pure-Go namespace creation runs the calling binary itself
// as the sandbox's init — Start re-execs /proc/self/exe with an
// internal marker in the environment, and this package's init takes
// over inside the fresh namespaces. Every package init of the calling
// binary runs there first, in that child, before the takeover. A
// consumer's init must therefore be free of side effects the marker
// environment would make wrong (see docs/specs/sandbox.md, Re-exec).
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// Isolation describes the strength of the boundary a sandbox achieved.
type Isolation int

const (
	// None: the floor MinTier can state — accept any row. No backend
	// reports it; sandbox never bare-execs.
	None Isolation = iota
	// Minimal: resource bounds by the strongest accounting the
	// platform affords — the kernel's where it has one, darwin's
	// watchdog where it has none — with their accounting reported,
	// and no security boundary: the world is the caller's own, so a
	// stated Root, Hostname, read-only grant, or denied network is
	// refused (ErrUndeliverable), and the lifetime ties are the
	// weakest — cancellation kills the run's process group, which a
	// payload can leave with setsid, and caller death reaches the
	// direct child alone on Linux and nothing on darwin
	// (docs/specs/sandbox.md, "No orphans"). A run on it states at
	// least one limit: sandbox never bare-execs.
	Minimal
	// OS: an OS-policy security boundary (Landlock, Seatbelt,
	// AppContainer). On Linux and darwin the row has no namespaces:
	// it presents no hostname (a stated one is refused,
	// ErrUndeliverable), it bounds the world to a Root at the tree's
	// host path rather than at "/" (loading static entrypoints only on
	// Linux, and Mach-O executables whose libraries are the platform
	// substrate or image-relative on darwin), and it refuses a
	// read-only grant without a Root; its kill ties are the Minimal
	// row's (docs/specs/sandbox.md, the ladder).
	OS
	// Strong: a kernel-enforced boundary (Linux namespaces).
	Strong
)

func (i Isolation) String() string {
	switch i {
	case None:
		return "none"
	case Minimal:
		return "minimal"
	case OS:
		return "os"
	case Strong:
		return "strong"
	default:
		return "unknown"
	}
}

// Error is a constant sentinel error returned by sandbox.
type Error string

func (e Error) Error() string { return string(e) }

// ErrUnsupported is returned when no sandbox backend exists for the platform.
const ErrUnsupported Error = "sandbox: unsupported platform"

// Access is the permission granted on a host path exposed to the sandbox.
type Access int

const (
	ReadOnly Access = iota
	ReadWrite
)

func (a Access) String() string {
	switch a {
	case ReadOnly:
		return "read-only"
	case ReadWrite:
		return "read-write"
	default:
		return "unknown"
	}
}

// PathGrant exposes a host path inside the sandbox, at the same
// absolute path, at the given access level; a read-only grant is
// read-only throughout, submounts included, and needs a row that can
// make a path read-only — the Minimal row refuses one
// (ErrUndeliverable). Under a stated Root the
// path must already exist in the tree as the same kind of entry
// (directory or file), reached through no symlink at any component —
// the tree is the caller's to shape, and a grant with nowhere to land
// is an undeliverable intent (ErrUndeliverable), never a silent
// omission. Grants may not overlap one another or RuntimeDir: two
// intents over one path have no single delivery. A file granted
// under a Root has one name on the host: a second name could be the
// tree's own file (a hard link), which no path can see.
type PathGrant struct {
	Path   string
	Access Access
}

// Limits are resource caps applied to the sandboxed process. Zero means
// unlimited for that dimension. A backend maps them to the strongest
// native accounting the selected row admits (docs/specs/sandbox.md,
// "Bounded means bounded") and reports which one enforced them
// (Stats.Accounting); it never rounds a cap silently — a cap it
// cannot enforce refuses Start.
type Limits struct {
	// MemoryBytes caps memory: memory.max of the sandbox's own cgroup
	// under cgroups, with swap closed to it (memory.swap.max 0) so the
	// cap is the whole of what the process holds — the payload is
	// killed at the bound; a kernel accounting no swap yet able to
	// hold it cannot close it and the run is accounted by rlimits
	// instead; RLIMIT_AS
	// under rlimits, which caps address space rather than use — a
	// runtime that reserves more address space than the cap (a Go
	// binary reserves well over 64 MiB) is refused at its very start,
	// loudly; on darwin, whose kernel refuses every memory rlimit to
	// an unprivileged process, the physical footprint of the run's
	// process group sampled by the watchdog (the platform's own
	// measure of what a process costs, anonymous and compressed pages
	// included, file-backed pages not), the group killed past the
	// bound. Which of them enforced it is reported (Stats.Accounting).
	MemoryBytes uint64
	// CPUSeconds caps CPU time: RLIMIT_CPU on every row, which Linux
	// ends with a kill at the limit and darwin with SIGXCPU, a signal
	// a payload may handle — so on darwin the watchdog's sample of
	// the group's CPU time kills behind it.
	CPUSeconds uint64
	MaxFiles   uint64 // open file descriptors (rlimits on every row)
	// MaxProcs caps the process and thread count: pids.max of the
	// sandbox's own cgroup under cgroups; RLIMIT_NPROC under rlimits,
	// which current kernels count within the sandbox's user namespace
	// (older ones over every task of the user, the host's included, so
	// a value below that count refuses the payload its first thread);
	// on darwin, whose process rlimit counts every process of the
	// user, the threads of the run's processes summed by the
	// watchdog (every process has at least one), the run killed past
	// the bound. Which of them enforced it is
	// reported (Stats.Accounting).
	MaxProcs uint64
}

// Accounting names the native mechanism that enforced a run's Limits
// — a reported fact of the run, so a bound-exceeded death is
// attributable to a specific enforcement.
type Accounting int

const (
	// AccountingNone: no limit was stated, so nothing enforced one.
	AccountingNone Accounting = iota
	// AccountingRlimits: POSIX resource limits on the process.
	AccountingRlimits
	// AccountingCgroups: a cgroup v2 the process was born into.
	AccountingCgroups
	// AccountingJobObject: a Windows Job Object.
	AccountingJobObject
	// AccountingWatchdog: the sandbox's own sampling of the kernel's
	// per-process readings over the run's process group, the group
	// killed at the bound — darwin's memory, CPU and process bounds,
	// whose kernel refuses every memory rlimit to an unprivileged
	// process, delivers the CPU limit as a signal a payload may
	// handle, and counts the user's processes rather than the run's;
	// the bound is exceeded by at most what the group can take in one
	// sampling interval, and the kill is counted by the bound that
	// made it (docs/specs/sandbox.md, "Bounded means bounded").
	AccountingWatchdog
)

// WatchdogInterval is the interval at which a sampled bound is
// checked — darwin's watchdog (AccountingWatchdog), and the CPU bound
// over a windows Job's account — so that the bound is exceeded by at
// most what the run can take in one interval.
const WatchdogInterval = 10 * time.Millisecond

func (a Accounting) String() string {
	switch a {
	case AccountingNone:
		return "none"
	case AccountingRlimits:
		return "rlimits"
	case AccountingCgroups:
		return "cgroups"
	case AccountingJobObject:
		return "job-object"
	case AccountingWatchdog:
		return "watchdog"
	default:
		return "unknown"
	}
}

// Spec describes a sandbox to create.
type Spec struct {
	// Exec is the absolute path of the binary to run inside the sandbox
	// — under a Root, a tree-absolute path resolved inside the tree.
	Exec string
	Args []string
	// Env is the process environment. nil inherits the host's (minus
	// internal variables) when no Root is stated; under a Root the
	// world is exactly the tree and the grants, and nil means an empty
	// environment — nothing of the host leaks in unstated.
	Env []string

	// WorkDir is the working directory for the process (inside the sandbox).
	WorkDir string

	// Root, if set, bounds the process's world to exactly this tree,
	// the PathGrants, and RuntimeDir — presented at "/" on rows with
	// mount namespaces, read-only except where a grant says otherwise
	// (docs/specs/sandbox.md, "Root is world-restriction"). Exec,
	// WorkDir, grant paths, and RuntimeDir are then tree-absolute, and
	// the entrypoint comes from the tree. The tree itself is never
	// written: nothing is created in it, not even transiently. A row
	// with no filesystem restriction at all (Minimal) cannot bound the
	// world and refuses a stated Root (ErrUndeliverable).
	Root string

	// Network grants the process the host's network. When false (default)
	// the process has no network: on rows with namespaces a fresh, empty
	// network namespace (a loopback, down), and on the others whatever
	// the row's mechanism set states (docs/specs/sandbox.md, the ladder).
	// A row whose mechanism set cannot deny the network (Minimal)
	// refuses to run with it false (ErrUndeliverable): admitting that
	// row through MinTier goes with granting the network.
	Network bool

	// PathGrants are host paths exposed into the sandbox.
	PathGrants []PathGrant

	// Limits caps process resources. On the Minimal row, whose whole
	// mechanism set is bounds, at least one must be stated.
	Limits Limits

	// RuntimeDir is a host directory the transport socket/pipe lives in; it is
	// made reachable, read-write, from inside the sandbox at the same path so
	// the host and the process can rendezvous across the boundary. Under a
	// stated Root the path must exist in the tree as a directory, like a
	// PathGrant.
	RuntimeDir string

	// Hostname sets the sandbox's hostname, at most 64 bytes. A row
	// with no hostname of its own to present — one without a UTS
	// namespace: the Linux OS row, Minimal — refuses a stated one
	// (ErrUndeliverable); it is never an omission. Reach names the
	// row ahead, so a caller states a hostname only where it can be
	// presented.
	Hostname string

	// MinTier is the weakest isolation the caller will accept, None
	// through Strong: New refuses any other value. Start fails with
	// ErrWeakerThanRequired — a *TierError carrying the row reached
	// and what the host lacks — before anything runs, if the row this
	// host reaches sits below it. The zero value, None, accepts any
	// row; admitting Minimal is informed consent to its weaker
	// lifetime ties (Minimal).
	MinTier Isolation

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// ErrWeakerThanRequired is returned by Start when the row this host
// reaches sits below Spec.MinTier: "this host cannot do it strongly
// enough". Nothing has run. The error is a *TierError, so a caller
// can read the row reached rather than parse the message.
const ErrWeakerThanRequired Error = "sandbox: platform cannot meet required isolation tier"

// TierError is a tier refusal as a value: the tier of the row this
// host reaches, the tier the Spec required, and what the host lacks
// for the higher rows this backend implements, in the order its
// probes found them. It unwraps to ErrWeakerThanRequired.
type TierError struct {
	Reached  Isolation
	Required Isolation
	Lacking  []string
}

func (e *TierError) Error() string {
	if len(e.Lacking) == 0 {
		return fmt.Sprintf("%v: this host reaches the %s row; %s required", ErrWeakerThanRequired, e.Reached, e.Required)
	}
	return fmt.Sprintf("%v: this host reaches the %s row (%s); %s required", ErrWeakerThanRequired, e.Reached, strings.Join(e.Lacking, "; "), e.Required)
}

func (e *TierError) Unwrap() error { return ErrWeakerThanRequired }

// ErrUndeliverable is returned by Start when a stated intent cannot be
// delivered on this host at all — a grant with no target in the tree,
// a Root that is not a directory — as distinct from
// ErrWeakerThanRequired: "this host cannot do what you asked" rather
// than "this host cannot do it strongly enough".
const ErrUndeliverable Error = "sandbox: intent cannot be delivered on this host"

// KillExitCode is the exit code (128 + 9) reported for a SIGKILL death
// on Unix and used on Windows when sandbox terminates a run through
// cancellation, Destroy, Signal(os.Kill), or a resource bound.
const KillExitCode = 137

// ExitStatus reports how the sandboxed process terminated. On Windows,
// processes terminated by sandbox exit with Code == KillExitCode and
// Signaled == false.
type ExitStatus struct {
	Code     int
	Signaled bool
	Signal   os.Signal
}

// Stats are the run's accounting facts: which mechanism enforced the
// memory and process-count limits — the CPU-time and open-files
// limits are rlimits on every row, so a CPU-time death is
// RLIMIT_CPU's, or on darwin the watchdog's behind it — and, where
// the mechanism keeps counters (cgroups, the watchdog), the peak
// memory use and the bound enforcements that happened: processes the
// memory bound killed (the watchdog's one kill of the group), forks
// the process bound refused, the kill by the CPU bound — the
// watchdog's on darwin; on Linux the kernel's at RLIMIT_CPU, told
// by the dead process's own CPU time at the bound — and the
// watchdog's kill by the process bound, so that a bound-exceeded
// death is attributable on every row delivered (a memory or process
// rlimit refuses the payload alone, an allocation or a fork, and
// kills nothing). Zero counters under rlimits otherwise mean the
// mechanism does not count, not that nothing happened; a zero peak
// under cgroups on a kernel before 5.19 means the kernel keeps no
// peak. On darwin the peak is the group's physical footprint summed:
// the platform's own measure of what a process costs, anonymous and
// compressed pages included, file-backed pages not.
type Stats struct {
	Accounting      Accounting
	MemoryPeakBytes uint64
	MemoryKills     uint64
	ForksRefused    uint64
	CPUKills        uint64
	ProcessKills    uint64
}

// Sandbox is a created-but-not-necessarily-started sandbox for one process.
type Sandbox interface {
	// Start launches the process. The context governs the process
	// lifetime: cancelling it kills the run by the strongest tie the
	// row holds — the pid namespace on Strong, the cgroup where the run
	// was placed in one, and the process group otherwise, which a
	// payload can leave with setsid (docs/specs/sandbox.md, "No
	// orphans").
	Start(ctx context.Context) error
	// Wait blocks until the process exits. A non-zero exit is reported in the
	// ExitStatus with a nil error; only failures to wait return an error.
	Wait() (ExitStatus, error)
	// Signal sends a signal to the sandboxed process.
	Signal(sig os.Signal) error
	// Destroy tears down the sandbox, killing the process if still
	// running by the same ties as cancellation.
	Destroy() error
	// Stats returns the run's accounting facts: live while the process
	// runs, final after Wait.
	Stats() (Stats, error)
	// Tier reports the isolation actually achieved: None until Start
	// has succeeded, then the tier of the row whose mechanism set
	// fully applied.
	Tier() Isolation
}

// New creates a sandbox for the given spec using the platform backend.
func New(spec Spec) (Sandbox, error) {
	if spec.MinTier < None || spec.MinTier > Strong {
		return nil, fmt.Errorf("sandbox: MinTier %d names no tier (%s through %s)", spec.MinTier, None, Strong)
	}
	for _, g := range spec.PathGrants {
		if g.Access != ReadOnly && g.Access != ReadWrite {
			return nil, fmt.Errorf("sandbox: PathGrant %q has invalid Access %d (%s or %s)", g.Path, g.Access, ReadOnly, ReadWrite)
		}
	}
	spec.Args = slices.Clone(spec.Args)
	spec.Env = slices.Clone(spec.Env)
	spec.PathGrants = slices.Clone(spec.PathGrants)
	sb, err := newSandbox(spec)
	if err != nil {
		return nil, err
	}
	if spec.Exec == "" {
		return nil, errors.New("sandbox: Spec.Exec is required")
	}
	return sb, nil
}

// Reach reports the row this host reaches for spec — the one Start
// would select, by the same probes and the same rule, which reads
// one thing of the spec, whether the network is granted — as its
// tier, with what the host lacks for the rows above it in probe
// order (docs/specs/sandbox.md, "Rows are selected by probes"). The
// answer is the selection alone: MinTier is not consulted (a row
// below it is Start's refusal), nothing of the world is resolved,
// and the tier a run reports is derived from what applied, never
// from this answer. Reading the selection is the probe: the first
// read in a process re-execs the calling binary as a probe child,
// so the Re-exec clause's constraint on a consumer's package init
// governs this call as it governs Start, and a probe the context
// ends is an error, not an answer. A caller whose intent depends on
// the row — a hostname only a row with a UTS namespace presents —
// states it against the answer. A platform with no backend reports
// ErrUnsupported.
func Reach(ctx context.Context, spec Spec) (Isolation, []string, error) {
	return reach(ctx, spec)
}
