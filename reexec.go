//go:build linux || darwin

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"github.com/greatliontech/sandbox/internal/rlimit"
	"golang.org/x/sys/unix"
)

// Start re-execs the calling binary with envInit set; the init() below
// intercepts that, reads the init config from a pipe (envInitFD),
// composes the row's world — on Linux inside the namespaces the Go
// runtime created at clone time via SysProcAttr, no cgo and
// identical isolation to a C-driven clone; on darwin the bounds and
// the working directory, the profile applied by the platform's own
// applier in a second stage — then execs the target. A second pipe
// (envStatusFD) carries the outcome of composition back: the init
// marks it close-on-exec and writes one sentinel byte immediately
// before the payload's exec, then either the exec closes the pipe or
// its failure is written after the sentinel; a staged plan writes an
// applying marker instead, leaves the pipe open across the applier's
// exec, and the second stage of this binary under the applied
// mechanism writes the sentinel, so the applier's own death leaves
// the marker alone; a failure before exec is written before any
// sentinel, marked as an intent the host would not deliver or as the
// row's own mechanism failing to apply; and an init that dies
// earlier — a consumer package init exiting under the marker, a
// kill — leaves the pipe empty. Start reads the shapes apart, so a
// world that cannot be delivered refuses Start with the reason, a
// row that failed to apply is reported as that and never
// re-selected, and a payload that never ran is never reported as
// one that did.
const (
	envInit     = "_SANDBOX_INIT"
	envInitFD   = "_SANDBOX_INITFD"
	envStatusFD = "_SANDBOX_STATUSFD"
	envProbe    = "_SANDBOX_PROBE" // the re-exec is a host probe: exit at once

	statusExecing     = "\x00" // the init is about to exec the target
	statusErrno       = "\x01" // optional "<decimal-errno>:" header immediately before reason
	statusFailed      = "E"    // an intent the host would not deliver; the reason follows
	statusApplyFailed = "A"    // the row's mechanism failed to apply; the reason follows
	statusApplying    = "S"    // the init handed the run to the row's applier (a staged plan)
	statusStaged      = "T"    // the second stage runs under the applied mechanism
)

func init() {
	switch os.Getenv(envInit) {
	case "1":
		runInit() // never returns
	case "2":
		runStage() // never returns
	}
}

// initCommon is what every platform's init config carries: the row
// the parent selected, the working directory to enter, the limits
// the init applies to itself for the payload to inherit, and the
// payload's command, arguments and environment.
type initCommon struct {
	Row     string         `json:"row"`
	WorkDir string         `json:"workdir,omitempty"`
	Rlimits []rlimit.Limit `json:"rlimits,omitempty"`
	Cmd     string         `json:"cmd"`
	Args    []string       `json:"args,omitempty"`
	Env     []string       `json:"env"`
}

// execPlan is what the init execs once the row's world is composed.
// A staged plan execs the row's applier, which applies the row's
// mechanism and execs this binary again as the second stage
// (runStage): the status pipe stays open across the applier's exec
// and the sentinel is the second stage's to write, so the applier's
// own death reads as the row failing to apply, never as the
// payload's exit (docs/specs/sandbox.md, Re-exec).
type execPlan struct {
	Cmd     string              `json:"cmd"`
	Args    []string            `json:"args,omitempty"`
	Env     []string            `json:"env"`
	Rlimits []rlimit.Limit      `json:"rlimits,omitempty"`
	Staged  bool                `json:"staged,omitempty"`
	Run     func(stat *os.File) `json:"-"`

	// pidsMaxFile, pidsMax, and execAckFD (unserialized, Linux non-staged
	// only) apply cgroup pids.max and acknowledge supervised stage-2
	// readiness inside execPayload after LockOSThread, prepareExec
	// allocations, GC freeze, and late rlimits complete.
	pidsMaxFile *os.File
	pidsMax     uint64
	execAckFD   int
}

// runInit is the re-exec'd init: under the probe marker it exits at
// once, the host's answer being that the exec itself succeeded;
// otherwise it composes the row's world as the platform's
// composeInit has it and execs the plan — the payload, after the
// sentinel, or a staged plan's applier, after the applying marker —
// a failure reported through the status pipe for the parent to read
// apart (classifyStatus). The platform's composeInit returns the
// exec plan: the command, its arguments and its environment.
func runInit() {
	if os.Getenv(envProbe) == "1" {
		rawExit(0) // a host probe: the clone succeeded, nothing else is asked
	}
	status := statusPipe()
	report := func(msg string) {
		if status != nil {
			status.WriteString(msg)
			status.Close()
		} else {
			fmt.Fprintln(os.Stderr, "sandbox-init:", msg)
		}
	}
	plan, err := composeInit()
	if err != nil {
		var intent intentError
		if errors.As(err, &intent) {
			report(formatStatusFailure(statusFailed, err.Error(), err))
		} else {
			report(formatStatusFailure(statusApplyFailed, err.Error(), err))
		}
		rawExit(127)
	}
	if plan.Staged {
		// The applier inherits the pipe; the second stage writes the
		// sentinel. The applying marker tells the parent the applier
		// was reached, so its death reads as the row failing to apply.
		if status != nil {
			if _, err := status.WriteString(statusApplying); err != nil {
				fmt.Fprintln(os.Stderr, "sandbox-init: status pipe:", err)
				rawExit(127)
			}
		}
		argv := append([]string{plan.Cmd}, plan.Args...)
		err = syscall.Exec(plan.Cmd, argv, plan.Env)
		// An argument list the platform refuses is the intent's size
		// (the payload's arguments and environment ride the
		// applier's), not the row failing.
		reason := fmt.Sprintf("exec %s: %v", plan.Cmd, err)
		if errors.Is(err, syscall.E2BIG) {
			report(formatStatusFailure(statusFailed, reason, err))
		} else {
			report(formatStatusFailure(statusApplyFailed, reason, err))
		}
		rawExit(127)
	}
	if plan.Run != nil {
		plan.Run(status)
		rawExit(127)
	}
	execPayload(status, plan)
}

// execPayload is the init's last act on every platform: OS thread pinning,
// C-string exec buffers, and the post-limit failure scratch buffer are
// prepared first; cgroup pids.max and late rlimits (including RLIMIT_AS)
// are applied before the sentinel is written; the status pipe is marked
// close-on-exec, the sentinel is written, and the payload is execed with
// zero intervening thread creations or Go heap allocations.
func execPayload(status *os.File, plan execPlan) {
	runtime.LockOSThread()
	reportPreExec := func(reason string, cause error) {
		if plan.pidsMaxFile != nil {
			_ = plan.pidsMaxFile.Close()
		}
		if plan.execAckFD > 0 {
			_ = syscall.Close(plan.execAckFD)
		}
		if status != nil {
			status.WriteString(formatStatusFailure(statusFailed, reason, cause))
			status.Close()
		} else {
			fmt.Fprintln(os.Stderr, "sandbox-init:", reason)
		}
		rawExit(127)
	}
	argv := append([]string{plan.Cmd}, plan.Args...)
	prep, err := prepareExec(plan.Cmd, argv, plan.Env)
	if err != nil {
		reportPreExec(fmt.Sprintf("exec %s: %v", plan.Cmd, err), err)
	}
	statusFD := -1
	if status != nil {
		statusFD = int(status.Fd())
		if _, err := unix.FcntlInt(uintptr(statusFD), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			if plan.pidsMaxFile != nil {
				_ = plan.pidsMaxFile.Close()
			}
			if plan.execAckFD > 0 {
				_ = syscall.Close(plan.execAckFD)
			}
			fmt.Fprintln(os.Stderr, "sandbox-init: status pipe:", err)
			rawExit(127)
		}
	}
	pidsFD := -1
	if plan.pidsMaxFile != nil {
		pidsFD = int(plan.pidsMaxFile.Fd())
		_, _ = unix.FcntlInt(uintptr(pidsFD), unix.F_SETFD, unix.FD_CLOEXEC)
	}
	if plan.execAckFD > 0 {
		_, _ = unix.FcntlInt(uintptr(plan.execAckFD), unix.F_SETFD, unix.FD_CLOEXEC)
	}
	errBuf := make([]byte, 0, 256+len(plan.Cmd))
	var pidsBuf [24]byte
	execMarker := [1]byte{statusExecing[0]}
	ackMarker := [1]byte{'E'}
	// Drain any concurrent GC mark phase started during package init or
	// prepareExec and disable further GC triggers before lowering pids.max
	// or RLIMIT_AS, so background mark workers cannot enlist or spawn OS
	// threads after the process-count cap takes effect.
	debug.SetGCPercent(-1)
	finishExit := func() {
		runtime.KeepAlive(plan.pidsMaxFile)
		runtime.KeepAlive(status)
		rawExit(127)
	}
	if pidsFD >= 0 {
		pidsBytes := strconv.AppendUint(pidsBuf[:0], plan.pidsMax, 10)
		wErr := rawWrite(pidsFD, pidsBytes)
		cErr := rawClose(pidsFD)
		if wErr != 0 || cErr != 0 {
			pErrno := wErr
			if pErrno == 0 {
				pErrno = cErr
			}
			pText := pErrno.Error()
			if statusFD >= 0 {
				errBuf = append(errBuf, statusApplyFailed...)
				if uint64(pErrno) <= math.MaxUint32 {
					errBuf = append(errBuf, statusErrno...)
					errBuf = strconv.AppendUint(errBuf, uint64(pErrno), 10)
					errBuf = append(errBuf, ':')
				}
				errBuf = append(errBuf, "process bound: "...)
				errBuf = append(errBuf, pText...)
				_ = rawWrite(statusFD, errBuf)
				_ = rawClose(statusFD)
			} else {
				errBuf = append(errBuf, "sandbox-init: process bound: "...)
				errBuf = append(errBuf, pText...)
				errBuf = append(errBuf, '\n')
				_ = rawWrite(2, errBuf)
			}
			finishExit()
		}
	}
	if len(plan.Rlimits) > 0 {
		if failedLim, rErr := rlimit.SetRaw(plan.Rlimits); rErr != 0 {
			rText := rErr.Error()
			if statusFD >= 0 {
				errBuf = append(errBuf, statusFailed...)
				if uint64(rErr) <= math.MaxUint32 {
					errBuf = append(errBuf, statusErrno...)
					errBuf = strconv.AppendUint(errBuf, uint64(rErr), 10)
					errBuf = append(errBuf, ':')
				}
				errBuf = append(errBuf, "bound: setrlimit resource "...)
				errBuf = strconv.AppendInt(errBuf, int64(failedLim.Resource), 10)
				errBuf = append(errBuf, " to "...)
				errBuf = strconv.AppendUint(errBuf, failedLim.Cur, 10)
				errBuf = append(errBuf, '/')
				errBuf = strconv.AppendUint(errBuf, failedLim.Max, 10)
				errBuf = append(errBuf, ": "...)
				errBuf = append(errBuf, rText...)
				_ = rawWrite(statusFD, errBuf)
				_ = rawClose(statusFD)
			} else {
				errBuf = append(errBuf, "sandbox-init: bound: "...)
				errBuf = append(errBuf, rText...)
				errBuf = append(errBuf, '\n')
				_ = rawWrite(2, errBuf)
			}
			finishExit()
		}
	}
	if plan.execAckFD > 0 {
		if wErr := rawWrite(plan.execAckFD, ackMarker[:]); wErr != 0 {
			finishExit()
		}
	}
	if statusFD >= 0 {
		if wErr := rawWrite(statusFD, execMarker[:]); wErr != 0 {
			// Without the sentinel a running payload would read as a
			// death before exec; better not to run it.
			finishExit()
		}
	}
	errno := execPrepared(prep)
	// Only a failed exec returns; its reason follows the sentinel using
	// pre-allocated scratch memory so an active RLIMIT_AS cannot trigger
	// a Go heap allocation failure while reporting the kernel refusal.
	errText := errno.Error()
	if statusFD >= 0 {
		errBuf = append(errBuf, statusFailed...)
		if errno > 0 && uint64(errno) <= math.MaxUint32 {
			errBuf = append(errBuf, statusErrno...)
			errBuf = strconv.AppendUint(errBuf, uint64(errno), 10)
			errBuf = append(errBuf, ':')
		}
		errBuf = append(errBuf, "exec "...)
		errBuf = append(errBuf, plan.Cmd...)
		errBuf = append(errBuf, ": "...)
		errBuf = append(errBuf, errText...)
		_ = rawWrite(statusFD, errBuf)
		_ = rawClose(statusFD)
	} else {
		errBuf = append(errBuf, "sandbox-init: exec "...)
		errBuf = append(errBuf, plan.Cmd...)
		errBuf = append(errBuf, ": "...)
		errBuf = append(errBuf, errText...)
		errBuf = append(errBuf, '\n')
		_ = rawWrite(2, errBuf)
	}
	finishExit()
}

func formatStatusFailure(marker, reason string, cause error) string {
	var errno syscall.Errno
	if errors.As(cause, &errno) && errno > 0 && uint64(errno) <= math.MaxUint32 {
		return marker + statusErrno + strconv.FormatUint(uint64(errno), 10) + ":" + reason
	}
	return marker + reason
}

// statusPipe opens the composition-status pipe, inheritable until the
// payload's exec marks it close-on-exec (execPayload).
func statusPipe() *os.File {
	fd, err := strconv.Atoi(os.Getenv(envStatusFD))
	if err != nil {
		return nil
	}
	return os.NewFile(uintptr(fd), "sandbox-status")
}

// beforeConfigWrite is the seam tests set to hold the config write
// back, so an init that dies on its own is dead before the write.
var beforeConfigWrite func()

// initUnread reports whether a config write's failure is the init dead
// before reading it: the write refused for want of a reader, with
// nothing reported on the status pipe. Such a death is the empty
// status pipe's report (startFailure's initDied, the Re-exec
// clause's contract breach), never the write's; any other write
// failure is its own.
func initUnread(encodeErr error, status []byte) bool {
	return errors.Is(encodeErr, syscall.EPIPE) && len(status) == 0
}

// readInitConfig decodes the config the parent wrote for the init
// from the pipe the environment names, closing it: nothing of the
// parent's view is left open for the payload to find.
func readInitConfig[T any]() (T, error) {
	var cfg T
	fdStr := os.Getenv(envInitFD)
	fd, err := strconv.Atoi(fdStr)
	if err != nil {
		return cfg, fmt.Errorf("bad %s=%q: %w", envInitFD, fdStr, err)
	}
	f := os.NewFile(uintptr(fd), "sandbox-config")
	if f == nil {
		return cfg, fmt.Errorf("invalid config fd %d", fd)
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("decode config: %w", err)
	}
	return cfg, nil
}

// intentError marks an init failure that is the caller's intent
// failing on this host — a stated working directory the process
// cannot enter, a bound the host will not set — rather than the
// row's mechanism failing to apply; the parent reports the two apart
// (startFailure).
type intentError struct{ err error }

func (e intentError) Error() string { return e.err.Error() }
func (e intentError) Unwrap() error { return e.err }

type applyFailedError struct {
	tier   Isolation
	reason string
	errno  syscall.Errno
}

func (e *applyFailedError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("sandbox: the %s row failed to apply on this host: %s", e.tier, e.reason)
}

func (e *applyFailedError) Unwrap() error {
	if e == nil || e.errno == 0 {
		return nil
	}
	return e.errno
}

// startFailure is Start's error for an init that did not exec the
// payload: an intent refused, the row failing to apply, or the init
// dying — by the caller's context, or by itself, which is the
// re-exec contract breached (docs/specs/sandbox.md, Re-exec).
func startFailure(tier Isolation, outcome initOutcome, reason string, errno syscall.Errno, status []byte, ctxErr, waitErr error) error {
	switch outcome {
	case initRefused:
		return newUndeliverableError(reason, errno)
	case initApplyFailed:
		return &applyFailedError{tier: tier, reason: reason, errno: errno}
	case initDied:
		if ctxErr != nil {
			return fmt.Errorf("sandbox: the init was ended before exec: %w", ctxErr)
		}
		return fmt.Errorf("sandbox: %s", initBreach("the init died before exec", waitErr))
	case initApplierDied:
		if ctxErr != nil {
			return fmt.Errorf("sandbox: the init was ended before exec: %w", ctxErr)
		}
		return fmt.Errorf("sandbox: the %s row failed to apply on this host: its applier exited before the second stage ran (%v), or a package init of this binary acted under %s=2", tier, waitErr, envInit)
	case initStageDied:
		if ctxErr != nil {
			return fmt.Errorf("sandbox: the init was ended before exec: %w", ctxErr)
		}
		return fmt.Errorf("sandbox: the second stage died before exec (%v)", waitErr)
	}
	return fmt.Errorf("sandbox: unreadable init status %q", status)
}

// initBreach is the report of a re-exec'd init that died on its own
// — a package init of the calling binary acting under the marker,
// the Re-exec clause's contract breached (docs/specs/sandbox.md) —
// opening with what died, as the caller tells it.
func initBreach(what string, waitErr error) string {
	return fmt.Sprintf("%s (%v): a package init of this binary must not act under %s", what, waitErr, envInit)
}

// initOutcome is what the status pipe's content says happened in the
// init child.
type initOutcome int

const (
	initDied        initOutcome = iota // nothing written: died before composing
	initRefused                        // an intent refused before or at exec, with a reason
	initApplyFailed                    // the row's mechanism failed to apply, with a reason
	initExeced                         // the sentinel alone: the target is running
	initGarbled                        // a shape the protocol never writes
	initApplierDied                    // the applying marker alone: the applier never reached the second stage
	initStageDied                      // the stage marker alone: the second stage died before composing
)

// classifyStatus reads the status pipe's content into an outcome and,
// for a failure, its reason and optional syscall.Errno.
func classifyStatus(status []byte) (initOutcome, string, syscall.Errno) {
	decode := func(out initOutcome, body string) (initOutcome, string, syscall.Errno) {
		if strings.HasPrefix(body, statusErrno) {
			numStr, rest, ok := strings.Cut(strings.TrimPrefix(body, statusErrno), ":")
			if !ok || strings.HasPrefix(numStr, "0") {
				return initGarbled, "", 0
			}
			n, err := strconv.ParseUint(numStr, 10, 32)
			if err != nil {
				return initGarbled, "", 0
			}
			return out, strings.TrimSpace(rest), syscall.Errno(n)
		}
		return out, strings.TrimSpace(body), 0
	}
	st := string(status)
	if strings.HasPrefix(st, statusApplying) {
		// The applier was reached: nothing after the marker is the
		// applier dying before the second stage ran, an error marker
		// right after is the init's exec of the applier itself failing
		// (e.g. E2BIG or missing applier), and the stage marker alone
		// is the second stage dying before composing.
		st = strings.TrimPrefix(st, statusApplying)
		if st == "" {
			return initApplierDied, "", 0
		}
		switch {
		case strings.HasPrefix(st, statusFailed):
			return decode(initRefused, strings.TrimPrefix(st, statusFailed))
		case strings.HasPrefix(st, statusApplyFailed):
			return decode(initApplyFailed, strings.TrimPrefix(st, statusApplyFailed))
		case strings.HasPrefix(st, statusStaged):
			st = strings.TrimPrefix(st, statusStaged)
			if st == "" {
				return initStageDied, "", 0
			}
		default:
			return initGarbled, "", 0
		}
	}
	switch {
	case st == "":
		return initDied, "", 0
	case st == statusExecing:
		return initExeced, "", 0
	case strings.HasPrefix(st, statusFailed):
		return decode(initRefused, strings.TrimPrefix(st, statusFailed))
	case strings.HasPrefix(st, statusApplyFailed):
		return decode(initApplyFailed, strings.TrimPrefix(st, statusApplyFailed))
	case strings.HasPrefix(st, statusExecing+statusFailed):
		return decode(initRefused, strings.TrimPrefix(st, statusExecing+statusFailed))
	}
	return initGarbled, "", 0
}

// initEnv is the re-exec'd init's environment: the markers it reads
// and nothing of the host's — the payload's environment is the
// config's to carry, and the init's own composition needs none.
func initEnv() []string {
	return []string{envInit + "=1", envInitFD + "=3", envStatusFD + "=4"}
}

// hostProbeEnv is a host probe's environment: the re-exec marker and the
// probe marker, under which the init exits at once.
func hostProbeEnv() []string {
	return []string{envInit + "=1", envProbe + "=1"}
}

// launchInit runs cmd as the init through the protocol: the config
// and status pipes made and handed over as descriptors 3 and 4, the
// init's environment the markers alone, cmd started, started called
// while the init is certainly alive — it blocks on its config until
// written — then the config written and the status read to its end.
// A failure of the protocol itself — a pipe, the start, started, the
// read, a write the init's own death does not explain — ends the
// init by kill, reaps it and is the error returned; otherwise the
// outcome the status says and the status itself are returned, the
// init running the payload where the outcome is initExeced and
// exited otherwise, the caller's to reap. The config is streamed
// concurrently with draining the status pipe so configs larger than
// the OS pipe buffer never deadlock; a dead reader turns the write
// into EPIPE, which the status read explains (initUnread).
func launchInit(cmd *exec.Cmd, cfg any, started func() error, kill func()) (initOutcome, string, syscall.Errno, []byte, error) {
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return initDied, "", 0, nil, fmt.Errorf("sandbox: config pipe: %w", err)
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		cfgR.Close()
		cfgW.Close()
		return initDied, "", 0, nil, fmt.Errorf("sandbox: status pipe: %w", err)
	}
	cmd.Env = initEnv()
	cmd.ExtraFiles = append([]*os.File{cfgR, statusW}, cmd.ExtraFiles...)
	if err := cmd.Start(); err != nil {
		cfgR.Close()
		cfgW.Close()
		statusR.Close()
		statusW.Close()
		return initDied, "", 0, nil, fmt.Errorf("sandbox: start: %w", err)
	}
	// The child holds its own copies; close ours so EOF can reach us.
	cfgR.Close()
	statusW.Close()
	ended := func(err error) (initOutcome, string, syscall.Errno, []byte, error) {
		cfgW.Close()
		statusR.Close()
		kill()
		waitErr := cmd.Wait()
		if waitErr != nil {
			err = fmt.Errorf("%w (init: %v)", err, waitErr)
		}
		return initDied, "", 0, nil, err
	}
	if started != nil {
		if err := started(); err != nil {
			return ended(err)
		}
	}
	if beforeConfigWrite != nil {
		beforeConfigWrite()
	}
	// Stream the JSON config concurrently with draining statusR so
	// configs larger than the OS pipe buffer never deadlock.
	encodeCh := make(chan error, 1)
	go func() {
		err := json.NewEncoder(cfgW).Encode(cfg)
		cfgW.Close()
		encodeCh <- err
	}()
	status, readErr := io.ReadAll(statusR)
	statusR.Close()
	if readErr != nil {
		// Unblock any stalled config writer before waiting for it.
		cfgW.Close()
		kill()
		<-encodeCh
		waitErr := cmd.Wait()
		err := fmt.Errorf("sandbox: read init status: %w", readErr)
		if waitErr != nil {
			err = fmt.Errorf("%w (init: %v)", err, waitErr)
		}
		return initDied, "", 0, nil, err
	}
	encodeErr := <-encodeCh
	if encodeErr != nil && !initUnread(encodeErr, status) {
		// The init never received a whole config; whatever it reported
		// is the consequence of this fault, not of the intent. A write
		// refused for want of a reader with nothing reported is the
		// init dead before reading, which the empty status pipe
		// reports as the death it is (startFailure).
		return ended(fmt.Errorf("sandbox: write init config: %v", encodeErr))
	}
	outcome, reason, errno := classifyStatus(status)
	return outcome, reason, errno, status, nil
}

// startInit launches the init (launchInit) and reads its outcome:
// nil with the payload running, or the failure — the protocol's own,
// or the init's as startFailure reads it, the init reaped.
func startInit(ctx context.Context, tier Isolation, cmd *exec.Cmd, cfg any, started func() error, kill func()) error {
	outcome, reason, errno, status, err := launchInit(cmd, cfg, started, kill)
	if err != nil {
		return err
	}
	if outcome == initExeced {
		return nil
	}
	// Every other shape means the init has exited: reap it so Start's
	// failure is the whole story.
	waitErr := cmd.Wait()
	return startFailure(tier, outcome, reason, errno, status, ctx.Err(), waitErr)
}

// exitStatusOf reads how a reaped process ended: a signal death with
// the code 128 plus the signal, as a shell reports it.
func exitStatusFromWaitStatus(ws syscall.WaitStatus) ExitStatus {
	if ws.Signaled() {
		sig := ws.Signal()
		return ExitStatus{
			Code:     128 + int(sig),
			Signaled: true,
			Signal:   sig,
		}
	}
	return ExitStatus{Code: ws.ExitStatus()}
}

func exitStatusOf(ps *os.ProcessState) ExitStatus {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok {
		return exitStatusFromWaitStatus(ws)
	}
	return ExitStatus{Code: ps.ExitCode()}
}

// reaped reads a reaped payload's end from Wait's error: its exit
// status where the process ran and ended, by exit or by signal; the
// failure to wait otherwise.
func reaped(cmd *exec.Cmd, err error) (ExitStatus, error) {
	var exit *exec.ExitError
	if err == nil || errors.As(err, &exit) {
		return exitStatusOf(cmd.ProcessState), nil
	}
	return ExitStatus{}, err
}
