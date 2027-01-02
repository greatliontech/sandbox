package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Isolation describes the strength of the boundary a sandbox achieved.
type Isolation int

const (
	// None is the floor MinTier can state to accept any row. No backend
	// reports it because sandbox never bare-execs.
	None Isolation = iota
	// Minimal enforces resource bounds using the strongest native
	// accounting the platform affords (cgroups or rlimits on Linux,
	// Job Objects on Windows, rlimits plus watchdog on macOS) with
	// accounting reported, and no security boundary. Because the world
	// remains the caller's own, any stated Root, Hostname, AsInit, read-only
	// grant, or denied network is refused with ErrUndeliverable.
	// Lifetime ties are the weakest: on Linux cancellation kills the
	// delegated cgroup when placed in one and otherwise the process
	// group (which a payload can leave with setsid), with caller death
	// reaching the direct child alone. On macOS cancellation kills the
	// process group and caller death has no kernel tie. On Windows the
	// Job Object uses KILL_ON_JOB_CLOSE, but the payload runs as the
	// caller's user and can escape the Job Object. A Minimal run must
	// state at least one limit so sandbox never bare-execs.
	Minimal
	// OS enforces an OS-policy security boundary (Landlock + seccomp on
	// Linux, Seatbelt on macOS, AppContainer on Windows). None of these
	// rows provide a UTS or PID namespace, so a stated Hostname or AsInit
	// is refused with ErrUndeliverable. Filesystem writes outside explicit
	// ReadWrite PathGrants, RuntimeDir, and standard pseudo-device I/O
	// (plus the AppContainer's ephemeral per-run package directory on
	// Windows) are always denied, whether Root is set or empty, and
	// ReadOnly PathGrants are accepted and enforced in both modes.
	// Under a Root, the tree is bounded at its host path rather than
	// pivoted to "/" (requiring static entrypoints on Linux and Mach-O
	// executables whose libraries are substrate or image-relative on
	// macOS). Kill ties match Minimal on Linux and macOS, while on
	// Windows the AppContainer prevents the payload from escaping its
	// KILL_ON_JOB_CLOSE Job Object.
	OS
	// Strong enforces a kernel namespace boundary (Linux user, mount,
	// PID, IPC, UTS, and optional network namespaces with a pivoted
	// read-only Root or read-only private host mount tree, isolated
	// read-only /proc and minimal /dev substrate, capability drop,
	// seccomp, and no_new_privs).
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

// PathGrant exposes a host path inside the sandbox at the given access
// level — by default at the same absolute path, or at Target when
// stated under a Root on a row that presents Root at "/". A read-only
// grant is read-only throughout, submounts included, and needs a row
// that can enforce read-only access (the Minimal row refuses one with
// ErrUndeliverable).
//
// When Target is empty, on Linux and macOS under a stated Root the
// path must already exist in the tree as the same kind of entry
// (directory or file), reached through no symlink at any component —
// a grant with nowhere to land is an undeliverable intent
// (ErrUndeliverable), never a silent omission; on Windows, grants land
// at their host paths with no entry required in the tree.
//
// When Target is non-empty, it must be a clean forward-slash
// tree-absolute path other than "/" (and never overlapping the
// platform's execution substrate such as /proc or /dev on Linux),
// requires a non-empty Spec.Root, and requires a row with mount
// namespaces presenting Root at "/" (Linux Strong; every non-pivoted
// row refuses a targeted grant with ErrUndeliverable). Any component
// of Target already present in Root must be a non-symlink directory
// (and if the leaf exists in Root, the same kind of entry as Path);
// missing intermediate directories and the missing mountpoint stub are
// synthesized in memory without writing to Root on disk.
//
// Grants may not overlap one another or RuntimeDir (on the host or at
// their targets in the tree): two intents over one entry have no single
// delivery. A file granted under a Root has one name on the host: a
// second name could be the tree's own file (a hard link), which no
// path can see.
type PathGrant struct {
	Path   string
	Target string
	Access Access
}

// Limits are resource caps applied to the sandboxed process. Zero means
// unlimited for that dimension. A backend maps them to the strongest
// native accounting the selected row admits (docs/specs/sandbox.md,
// "Bounded means bounded") and reports which mechanism enforced them
// via Stats.Accounting. It never rounds a cap silently and refuses Start
// when a stated bound cannot be enforced.
type Limits struct {
	// MemoryBytes caps memory. On Linux cgroups it sets memory.max with
	// swap closed (memory.swap.max = 0) so the cap covers all memory
	// held by the run, falling back to RLIMIT_AS when cgroups are
	// unavailable or when swap accounting is unavailable on a kernel
	// that can hold swap (RLIMIT_AS caps virtual address space, so
	// runtimes reserving more than the cap fail loudly at startup). On
	// Windows it configures a Job Object memory limit that kills on
	// violation. On macOS, where the kernel refuses RLIMIT_AS,
	// RLIMIT_DATA, and RLIMIT_RSS with EINVAL for unprivileged
	// processes, the watchdog samples the process group's physical
	// footprint (anonymous and compressed pages) and kills past the
	// bound. Stats.Accounting reports which mechanism applied.
	MemoryBytes uint64
	// CPUSeconds caps CPU time. Unix rows apply RLIMIT_CPU (Linux kills
	// at the limit, while macOS delivers catchable SIGXCPU so the
	// watchdog also kills behind it). Windows enforces CPU time via a
	// watchdog over the Job Object's total user and kernel CPU time,
	// backed by JOB_OBJECT_LIMIT_JOB_TIME.
	CPUSeconds uint64
	MaxFiles   uint64 // open file descriptors (rlimits on Unix, refused on Windows)
	// MaxProcs caps the process and thread count. Linux cgroups enforce
	// pids.max and fall back to RLIMIT_NPROC (scoped to the user
	// namespace on modern kernels, or per-UID on older kernels).
	// Windows enforces JOB_OBJECT_LIMIT_ACTIVE_PROCESS on the Job
	// Object. macOS sums thread counts across the run's process group
	// via the watchdog and kills past the bound. Stats.Accounting
	// reports which mechanism applied.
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
	// AccountingWatchdog samples the kernel's per-process readings over
	// the run's process group and kills the group at the bound. macOS
	// uses it for memory, CPU, and process bounds because the kernel
	// refuses unprivileged memory rlimits with EINVAL, delivers CPU
	// limits as a catchable signal, and scopes process rlimits to the
	// whole user. The bound is exceeded by at most what the group can
	// consume in one WatchdogInterval, and kills are recorded on the
	// corresponding Stats counter (docs/specs/sandbox.md, "Bounded
	// means bounded").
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
	// — under a Root, a tree-absolute path resolved inside the world
	// (across Root and any PathGrants placed into it on rows presenting
	// Root at "/", or inside Root on rows presenting Root at its host
	// path).
	Exec string
	Args []string
	// Env is the process environment. A nil slice inherits the host's
	// environment (minus internal variables) when no Root is stated.
	// Under a Root the world is strictly the tree and grants, so nil
	// means an empty environment and nothing of the host leaks in
	// unstated.
	Env []string

	// WorkDir is the working directory for the process inside the
	// sandbox — under a Root, a tree-absolute path resolved inside the
	// world (across Root and any PathGrants placed into it on rows
	// presenting Root at "/", or inside Root on rows presenting Root at
	// its host path).
	WorkDir string

	// Root, if set, bounds what the process may read to exactly this
	// tree, the PathGrants, RuntimeDir, and the platform's execution
	// substrate — presented at "/" on rows with mount namespaces,
	// read-only except where a grant says otherwise
	// (docs/specs/sandbox.md, "Root is world-restriction"). Exec,
	// WorkDir, default grant targets (or PathGrant.Target on rows
	// presenting Root at "/"), and RuntimeDir are then tree-absolute,
	// and the entrypoint comes from the composed tree. The tree itself
	// is never written: nothing is created in it, not even transiently.
	// Without a Root, the Unix Strong and OS rows keep the host's
	// readable view readable and executable (read-only throughout, all
	// mounts included) with writes strictly bounded to ReadWrite
	// PathGrants, RuntimeDir, and standard pseudo-device I/O, while the
	// Windows OS row (AppContainer) exposes system/package files, the
	// entrypoint's directory, and stated PathGrants with writes confined
	// to ReadWrite PathGrants, RuntimeDir, and the container's ephemeral
	// package directory. A row with no filesystem restriction at all
	// (Minimal) cannot bound the world and refuses a stated Root
	// (ErrUndeliverable).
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

	// RuntimeDir is a host directory where the transport socket or pipe
	// lives. It is exposed read-write inside the sandbox at the same
	// path so host and payload can rendezvous across the boundary. On
	// Linux and macOS under a stated Root, the path must exist in the
	// tree as a directory, like a PathGrant. On Windows it lands at its
	// host path with no entry required in the tree.
	RuntimeDir string

	// Hostname sets the sandbox's hostname, at most 64 bytes. Any row
	// without a UTS namespace (Linux OS, macOS OS, Windows OS, and all
	// Minimal rows) refuses a stated hostname with ErrUndeliverable
	// rather than silently omitting it. Callers can inspect Reach first
	// and state a hostname only when the selected row supports one.
	Hostname string

	// AsInit runs Exec directly as PID 1 (the init process) of an
	// isolated PID namespace: orphaned descendants reparent to it,
	// uncaught signals with default disposition are ignored by the
	// kernel, and its exit tears down every descendant in the sandbox.
	// When false (the default), the payload runs as an ordinary non-init
	// process whose orphaned descendants are reaped for it and whose
	// default signal dispositions hold. Any row without an isolated PID
	// namespace (Linux OS, macOS OS, Windows OS, and all Minimal rows)
	// refuses AsInit with ErrUndeliverable rather than approximating it.
	AsInit bool

	// MinTier is the weakest isolation the caller will accept, None
	// through Strong. New refuses any other value. Start fails with
	// ErrWeakerThanRequired (a *TierError carrying the row reached and
	// what the host lacks) before anything runs if the host's row sits
	// below MinTier. The zero value (None) accepts any row, including
	// Minimal with its weaker lifetime ties.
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
// than "this host cannot do it strongly enough". Where the host kernel
// refused delivery with a platform syscall.Errno (such as ETXTBSY,
// ENOENT, EACCES, or E2BIG), Start's refusal matches both
// ErrUndeliverable and that syscall.Errno via errors.Is and errors.As.
const ErrUndeliverable Error = "sandbox: intent cannot be delivered on this host"

type undeliverableError struct {
	reason string
	errno  syscall.Errno
}

func (e *undeliverableError) Error() string {
	if e == nil {
		return ""
	}
	return string(ErrUndeliverable) + ": " + e.reason
}

func (e *undeliverableError) Unwrap() error {
	if e == nil || e.errno == 0 {
		return nil
	}
	return e.errno
}

func (e *undeliverableError) Is(target error) bool {
	return e != nil && target == ErrUndeliverable
}

func newUndeliverableError(reason string, errno syscall.Errno) error {
	return &undeliverableError{reason: reason, errno: errno}
}

func undeliverablef(format string, args ...any) error {
	return newUndeliverableError(fmt.Sprintf(format, args...), 0)
}

func undeliverableCause(cause error, format string, args ...any) error {
	var errno syscall.Errno
	if cause != nil {
		_ = errors.As(cause, &errno)
	}
	return newUndeliverableError(fmt.Sprintf(format, args...), errno)
}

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
// stated Limits (cgroups, rlimits, Windows Job Object, macOS watchdog,
// or none when no limits were stated) along with peak memory usage and
// bound enforcement counters where the mechanism tracks them.
// MemoryKills counts processes killed by the memory bound, ForksRefused
// counts fork or process-creation failures at the process bound,
// CPUKills counts kills by the CPU bound (tracked on Linux under both
// cgroups and rlimits via the dead process's CPU clock at RLIMIT_CPU,
// and via the watchdog on macOS and Windows), and ProcessKills counts
// watchdog kills for exceeding the process/thread bound. Under rlimits,
// zero MemoryPeakBytes, MemoryKills, and ForksRefused mean rlimits
// refuse allocations or forks without exposing counts rather than that
// no refusal occurred, and a zero peak under cgroups on kernels before
// 5.19 means memory.peak is not exposed. On macOS, MemoryPeakBytes is
// the summed physical footprint of the process group.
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
	// ExitStatus with a nil error. Only failures to wait return an error.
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
// from this answer. Reading the selection is the probe: on Linux and
// macOS the first read in a process re-execs the calling binary as a
// probe child, so the Re-exec clause's constraint on a consumer's
// package init governs this call as it governs Start (Windows probes
// with a suspended system child without re-execing the caller binary),
// and a probe the context ends is an error, not an answer. A caller
// whose intent depends on the row — a hostname only a row with a UTS
// namespace presents — states it against the answer. A platform with
// no backend reports ErrUnsupported.
func Reach(ctx context.Context, spec Spec) (Isolation, []string, error) {
	return reach(ctx, spec)
}
