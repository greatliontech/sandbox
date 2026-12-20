//go:build linux

package nslinux

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Linux UAPI struct seccomp_data offsets and classic-BPF bounds.
// All supported Linux architectures (x86_64, aarch64, i386, arm) are
// little-endian (__AUDIT_ARCH_LE): each 64-bit seccomp_data.args[i]
// stores its low 32 bits at 16 + 8*i and its high 32 bits at 16 + 8*i + 4.
const (
	seccompOffNR       uint32 = 0
	seccompOffArch     uint32 = 4
	seccompOffArgs     uint32 = 16
	seccompWordSize    int    = 4
	seccompArgStride   uint32 = 8
	seccompMaxArgIndex uint32 = 5
	seccompMaxErrno    uint32 = 4095
	bpfMaxInsns        int    = 4096
	maxUncondChunk     int    = 255
	maxCondsPerRule    int    = 60
)

// Seccomp filter return actions (UAPI SECCOMP_RET_*).
const (
	ActionAllow       uint32 = unix.SECCOMP_RET_ALLOW
	ActionKillProcess uint32 = unix.SECCOMP_RET_KILL_PROCESS
	ActionErrno       uint32 = unix.SECCOMP_RET_ERRNO | (uint32(unix.EPERM) & unix.SECCOMP_RET_DATA)
)

// ErrnoAction encodes a SECCOMP_RET_ERRNO verdict returning errno to
// user space. A zero errno (which the kernel would report as a fake
// successful 0 return) or an errno above 4095 is refused at Assemble.
func ErrnoAction(errno syscall.Errno) uint32 {
	if uint64(errno) > uint64(seccompMaxErrno) {
		return unix.SECCOMP_RET_ERRNO | unix.SECCOMP_RET_DATA
	}
	return unix.SECCOMP_RET_ERRNO | (uint32(errno) & unix.SECCOMP_RET_DATA)
}

// ConditionOp is a 64-bit comparison operator on a seccomp_data argument.
type ConditionOp uint8

const (
	// Equal matches when the 64-bit syscall argument equals Value.
	Equal ConditionOp = iota + 1
	// NotEqual matches when the 64-bit syscall argument does not equal Value.
	NotEqual
)

// ArgCondition compares one 64-bit syscall argument (seccomp_data.args[Argument],
// 0 <= Argument <= 5) against Value across both 32-bit halves so upper-word
// bits on 64-bit ABIs can never bypass a 32-bit argument check.
type ArgCondition struct {
	Argument uint32
	Op       ConditionOp
	Value    uint64
}

// ConditionalSyscall matches Name when its syscall number matches and
// every condition in Conditions holds (logical AND). Multiple
// ConditionalSyscall entries for the same Name in a group act as logical OR.
type ConditionalSyscall struct {
	Name       string
	Conditions []ArgCondition
}

// SyscallGroup maps a non-empty set of unconditional and/or conditional
// syscall rules to Action.
type SyscallGroup struct {
	Action       uint32
	Names        []string
	Conditionals []ConditionalSyscall
}

// SeccompPolicy specifies a classic-BPF syscall filter for one syscall ABI.
type SeccompPolicy struct {
	DefaultAction uint32
	Groups        []SyscallGroup
}

type resolvedConditional struct {
	num   uint32
	conds []ArgCondition
}

type resolvedGroup struct {
	action uint32
	nums   []uint32
	conds  []resolvedConditional
}

func validateAction(act uint32) error {
	switch act {
	case ActionAllow, ActionKillProcess:
		return nil
	}
	if act&unix.SECCOMP_RET_ACTION_FULL == unix.SECCOMP_RET_ERRNO {
		data := act & unix.SECCOMP_RET_DATA
		if data == 0 {
			return errors.New("errno action must carry a non-zero errno")
		}
		if data > seccompMaxErrno {
			return fmt.Errorf("errno action %d exceeds maximum errno %d", data, seccompMaxErrno)
		}
		return nil
	}
	return fmt.Errorf("invalid seccomp action %#x", act)
}

// Assemble compiles p for architecture a into typed classic-BPF
// instructions. If seccomp_data.arch does not equal a.AuditID, the
// program returns DefaultAction (LoadArchGuard kills foreign-ABI calls
// separately when stacked); on x86_64, x32 syscalls (bit 30 set on nr)
// return ENOSYS when evaluated without an arch guard.
//
// Invariant: at the entry of every syscall number comparison, register A
// holds seccomp_data.nr; any conditional rule that loads argument words
// into register A reloads seccomp_data.nr along its condition-mismatch
// exit whenever further rules follow.
func (p SeccompPolicy) Assemble(a Arch) ([]bpf.Instruction, error) {
	if !a.valid() {
		return nil, fmt.Errorf("invalid architecture %q (%#x)", a.Name, a.AuditID)
	}
	if err := validateAction(p.DefaultAction); err != nil {
		return nil, fmt.Errorf("default action: %w", err)
	}
	if len(p.Groups) == 0 {
		return nil, errors.New("policy groups must not be empty")
	}

	groups := make([]resolvedGroup, 0, len(p.Groups))
	totalRules := 0
	for gi, g := range p.Groups {
		if err := validateAction(g.Action); err != nil {
			return nil, fmt.Errorf("group %d action: %w", gi, err)
		}
		if len(g.Names) == 0 && len(g.Conditionals) == 0 {
			return nil, fmt.Errorf("group %d must not be empty", gi)
		}
		rg := resolvedGroup{
			action: g.Action,
			nums:   make([]uint32, 0, len(g.Names)),
			conds:  make([]resolvedConditional, 0, len(g.Conditionals)),
		}
		uncondSeen := make(map[uint32]string, len(g.Names))
		for _, name := range g.Names {
			num, ok := a.SyscallNum(name)
			if !ok {
				return nil, fmt.Errorf("unknown syscall %q for arch %s", name, a.Name)
			}
			if prev, dup := uncondSeen[num]; dup {
				return nil, fmt.Errorf("duplicate syscall %q (%q) in group %d", name, prev, gi)
			}
			uncondSeen[num] = name
			rg.nums = append(rg.nums, num)
			totalRules++
		}
		for _, cs := range g.Conditionals {
			num, ok := a.SyscallNum(cs.Name)
			if !ok {
				return nil, fmt.Errorf("unknown syscall %q for arch %s", cs.Name, a.Name)
			}
			if _, conflict := uncondSeen[num]; conflict {
				return nil, fmt.Errorf("unconditional and conditional rules for %q in group %d", cs.Name, gi)
			}
			if len(cs.Conditions) == 0 {
				return nil, fmt.Errorf("conditional syscall %q in group %d has no conditions", cs.Name, gi)
			}
			if len(cs.Conditions) > maxCondsPerRule {
				return nil, fmt.Errorf("conditional syscall %q in group %d exceeds %d conditions", cs.Name, gi, maxCondsPerRule)
			}
			for _, c := range cs.Conditions {
				if c.Argument > seccompMaxArgIndex {
					return nil, fmt.Errorf("syscall %q argument index %d out of range [0, %d]", cs.Name, c.Argument, seccompMaxArgIndex)
				}
				if c.Op != Equal && c.Op != NotEqual {
					return nil, fmt.Errorf("syscall %q has invalid condition op %d", cs.Name, c.Op)
				}
			}
			rg.conds = append(rg.conds, resolvedConditional{num: num, conds: cs.Conditions})
			totalRules++
		}
		groups = append(groups, rg)
	}

	var insns []bpf.Instruction
	insns = append(insns,
		bpf.LoadAbsolute{Off: seccompOffArch, Size: seccompWordSize},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: a.AuditID, SkipTrue: 1},
		bpf.RetConstant{Val: p.DefaultAction},
		bpf.LoadAbsolute{Off: seccompOffNR, Size: seccompWordSize},
	)
	if a.AuditID == unix.AUDIT_ARCH_X86_64 {
		insns = append(insns,
			bpf.JumpIf{Cond: bpf.JumpBitsNotSet, Val: x32SyscallBit, SkipTrue: 1},
			bpf.RetConstant{Val: ErrnoAction(unix.ENOSYS)},
		)
	}

	emitted := 0
	for _, rg := range groups {
		if len(rg.nums) > 0 {
			insns = emitUnconditionalNums(insns, rg.nums, rg.action)
			emitted += len(rg.nums)
		}
		for _, rc := range rg.conds {
			emitted++
			moreRulesFollow := emitted < totalRules
			insns = emitConditionalRule(insns, rc.num, rc.conds, rg.action, moreRulesFollow)
		}
	}
	insns = append(insns, bpf.RetConstant{Val: p.DefaultAction})

	if len(insns) > bpfMaxInsns {
		return nil, fmt.Errorf("assembled filter length %d exceeds classic-BPF limit %d", len(insns), bpfMaxInsns)
	}
	return insns, nil
}

// emitUnconditionalNums appends JumpIf checks for nums in bounded
// <=255-instruction chunks so uint8 SkipTrue never overflows. Register A
// holds seccomp_data.nr on entry and remains untouched on fallthrough.
func emitUnconditionalNums(insns []bpf.Instruction, nums []uint32, action uint32) []bpf.Instruction {
	for len(nums) > 0 {
		chunk := nums
		if len(chunk) > maxUncondChunk {
			chunk = nums[:maxUncondChunk]
		}
		nums = nums[len(chunk):]

		m := len(chunk)
		for i := 0; i < m-1; i++ {
			insns = append(insns, bpf.JumpIf{
				Cond:     bpf.JumpEqual,
				Val:      chunk[i],
				SkipTrue: uint8(m - 1 - i),
			})
		}
		insns = append(insns,
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: chunk[m-1], SkipTrue: 1},
			bpf.RetConstant{Val: action},
		)
	}
	return insns
}

// emitConditionalRule appends one syscall + AND-ed 64-bit argument rule.
// Each ArgCondition emits exactly 4 instructions:
//
//   - Equal:    load hi; if hi != valHi -> fail; load lo; if lo != valLo -> fail
//   - NotEqual: load hi; if hi != valHi -> next; load lo; if lo == valLo -> fail
//
// When nr != num, register A is untouched and the initial JumpNotEqual
// skips past both RetConstant(action) and any nr-reload instruction.
// When nr == num and a condition fails, register A was overwritten by an
// argument word, so failTarget reloads seccomp_data.nr whenever
// moreRulesFollow is true (or lands directly on DefaultAction's return
// when this is the final rule).
func emitConditionalRule(insns []bpf.Instruction, num uint32, conds []ArgCondition, action uint32, moreRulesFollow bool) []bpf.Instruction {
	c := len(conds) // 1 <= c <= maxCondsPerRule (60), so 4*c + 2 <= 242 <= 255
	skipAll := uint8(4*c + 1)
	if moreRulesFollow {
		skipAll = uint8(4*c + 2)
	}
	base := len(insns)
	insns = append(insns, bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: num, SkipTrue: skipAll})

	// RetConstant(action) sits at base + 1 + 4*c; failTarget is immediately after it.
	failTarget := base + 2 + 4*c
	for _, cond := range conds {
		hi := uint32(cond.Value >> 32)
		lo := uint32(cond.Value)
		loOff := seccompOffArgs + seccompArgStride*cond.Argument
		hiOff := loOff + uint32(seccompWordSize)

		insns = append(insns, bpf.LoadAbsolute{Off: hiOff, Size: seccompWordSize})
		switch cond.Op {
		case Equal:
			jmpHiIdx := len(insns)
			insns = append(insns,
				bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: hi, SkipTrue: uint8(failTarget - jmpHiIdx - 1)},
				bpf.LoadAbsolute{Off: loOff, Size: seccompWordSize},
			)
			jmpLoIdx := len(insns)
			insns = append(insns,
				bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: lo, SkipTrue: uint8(failTarget - jmpLoIdx - 1)},
			)
		case NotEqual:
			insns = append(insns,
				bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: hi, SkipTrue: 2},
				bpf.LoadAbsolute{Off: loOff, Size: seccompWordSize},
			)
			jmpLoIdx := len(insns)
			insns = append(insns,
				bpf.JumpIf{Cond: bpf.JumpEqual, Val: lo, SkipTrue: uint8(failTarget - jmpLoIdx - 1)},
			)
		}
	}

	insns = append(insns, bpf.RetConstant{Val: action})
	if moreRulesFollow {
		insns = append(insns, bpf.LoadAbsolute{Off: seccompOffNR, Size: seccompWordSize})
	}
	return insns
}

// LoadSeccomp compiles policy for native to a classic-BPF program and
// installs it on every thread of the process (TSYNC), setting
// no_new_privs first — the kernel requires it for unprivileged filter
// installation. Irreversible for the process; syscalls the policy
// denies are denied from the moment this returns, so it must be the
// last verb before exec. Kernel preconditions: CONFIG_SECCOMP_FILTER;
// TSYNC since 3.17.
func LoadSeccomp(native Arch, policy SeccompPolicy) error {
	insns, err := policy.Assemble(native)
	if err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	if err := assembleAndInstall(insns); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	return nil
}

func assembleAndInstall(insns []bpf.Instruction) error {
	raw, err := bpf.Assemble(insns)
	if err != nil {
		return err
	}
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return installFilter(prog)
}

// installFilter sets no_new_privs and installs one BPF program on
// every thread of the process. The installation is issued raw rather
// than through a library: seccomp(2) with TSYNC reports a thread it
// could not synchronize — one already under a filter of its own, as
// a consumer package init on a locked thread can leave — by returning
// that thread's id with errno clear, and a check of errno alone reads
// that as success with no filter installed anywhere. Any non-zero
// return is a failure here. The goroutine is pinned to its thread for
// the two calls and stays pinned, as every verb on the exec path
// does.
func installFilter(prog []unix.SockFilter) error {
	if len(prog) == 0 || len(prog) > bpfMaxInsns {
		return fmt.Errorf("install: invalid BPF program length %d", len(prog))
	}
	runtime.LockOSThread() // no unlock: exec follows
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	r1, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	if errno == unix.ENOSYS {
		return fmt.Errorf("install: seccomp filters are not supported by this kernel: %w", errno)
	}
	if errno != 0 {
		return fmt.Errorf("install: %w", errno)
	}
	if r1 != 0 {
		return fmt.Errorf("install: thread %d could not be synchronized (a filter of its own?); no filter was installed", r1)
	}
	return nil
}

// KillProcessAvailable reports whether seccomp filters with the
// kill-process action are available here, or why not: seccomp(2)'s
// SECCOMP_GET_ACTION_AVAIL (kernel 4.14, the release that added
// SECCOMP_RET_KILL_PROCESS) answers 0 where the action exists; a
// kernel without seccomp(2) or without filters refuses with ENOSYS
// or EINVAL, and one that predates the action with EOPNOTSUPP —
// there an unknown action is read as kill-thread, weaker than the
// documented kill, so the arch guard could not hold as stated.
func KillProcessAvailable() error {
	action := ActionKillProcess
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action)))
	if errno != 0 {
		return fmt.Errorf("seccomp kill-process action: %w", errno)
	}
	return nil
}
