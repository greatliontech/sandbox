//go:build linux

package nslinux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// encodeSeccompData packs a 64-byte Linux struct seccomp_data buffer for
// golang.org/x/net/bpf.VM. On all supported little-endian Linux ABIs
// (x86_64, aarch64, i386, arm), seccomp_data places the low 32-bit word
// of each 64-bit field at its base offset (8 for instruction_pointer,
// 16+8*i for args[i]) and the high 32-bit word at base+4, and the
// kernel's seccomp_bpf_load reads each 32-bit word in native endianness.
// bpf.VM models network-packet BPF and reads each 32-bit LoadAbsolute
// word via binary.BigEndian.Uint32, so writing each 32-bit word in
// big-endian byte order at its little-endian word offset makes bpf.VM
// load the exact uint32 register A values the Linux kernel loads.
func encodeSeccompData(nr, auditArch uint32, ip uint64, args [6]uint64) [64]byte {
	var buf [64]byte
	binary.BigEndian.PutUint32(buf[0:4], nr)
	binary.BigEndian.PutUint32(buf[4:8], auditArch)
	binary.BigEndian.PutUint32(buf[8:12], uint32(ip))
	binary.BigEndian.PutUint32(buf[12:16], uint32(ip>>32))
	for i, arg := range args {
		off := 16 + 8*i
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(arg))
		binary.BigEndian.PutUint32(buf[off+4:off+8], uint32(arg>>32))
	}
	return buf
}

func runSeccompVM(tb testing.TB, insns []bpf.Instruction, nr, auditArch uint32, args [6]uint64) uint32 {
	tb.Helper()
	vm, err := bpf.NewVM(insns)
	if err != nil {
		tb.Fatalf("bpf.NewVM: %v", err)
	}
	pkt := encodeSeccompData(nr, auditArch, 0xdeadbeef_cafebabe, args)
	out, err := vm.Run(pkt[:])
	if err != nil {
		tb.Fatalf("vm.Run(nr=%#x, arch=%#x, args=%#x): %v", nr, auditArch, args, err)
	}
	return uint32(out)
}

func TestArchDescriptorsAndNativeUnixCrossCheck(t *testing.T) {
	arches := SupportedArches()
	seenAudit := make(map[uint32]string, len(arches))
	for _, a := range arches {
		if a.Name == "" || a.AuditID == 0 || !a.valid() {
			t.Fatalf("invalid supported arch: %+v", a)
		}
		if prev, dup := seenAudit[a.AuditID]; dup {
			t.Fatalf("duplicate audit ID %#x between %s and %s", a.AuditID, prev, a.Name)
		}
		seenAudit[a.AuditID] = a.Name

		seenNums := make(map[uint32]string, len(a.syscallMap()))
		for name, num := range a.syscallMap() {
			got, ok := a.SyscallNum(name)
			if !ok || got != num {
				t.Fatalf("%s SyscallNum(%q) = (%d, %v), want (%d, true)", a.Name, name, got, ok, num)
			}
			if prev, dup := seenNums[num]; dup {
				t.Fatalf("%s duplicate syscall number %d for %q and %q", a.Name, num, prev, name)
			}
			seenNums[num] = name
		}
		if _, ok := a.SyscallNum("not_a_linux_syscall"); ok {
			t.Fatalf("%s resolved bogus syscall name", a.Name)
		}
	}

	for goarch, want := range map[string]Arch{
		"amd64": ArchX86_64(),
		"arm64": ArchAArch64(),
		"386":   ArchI386(),
		"arm":   ArchARM(),
	} {
		got, err := archForGOARCH(goarch)
		if err != nil || got != want {
			t.Fatalf("archForGOARCH(%q) = (%+v, %v), want (%+v, nil)", goarch, got, err, want)
		}
	}
	for _, bad := range []string{"", "riscv64", "ppc64le", "mips"} {
		if got, err := archForGOARCH(bad); err == nil || !strings.Contains(err.Error(), "unsupported arch") {
			t.Fatalf("archForGOARCH(%q) = (%+v, %v), want unsupported arch error", bad, got, err)
		}
	}
	if _, ok := (Arch{}).SyscallNum("read"); ok {
		t.Fatal("zero Arch resolved a syscall")
	}

	native, err := NativeArch()
	if err != nil {
		t.Fatalf("NativeArch on %s: %v", runtime.GOARCH, err)
	}
	wantUnix := commonUnixSyscalls()
	for name, num := range archSpecificUnixSyscalls() {
		wantUnix[name] = num
	}
	nativeMap := native.syscallMap()
	for name, got := range nativeMap {
		want, ok := wantUnix[name]
		if !ok {
			t.Errorf("NativeArch (%s) maps %q=%d with no unix.SYS_* witness in test table", native.Name, name, got)
			continue
		}
		if got != want {
			t.Errorf("NativeArch (%s) %q = %d, want unix.SYS_* = %d", native.Name, name, got, want)
		}
	}
	for name, want := range wantUnix {
		got, ok := native.SyscallNum(name)
		if !ok || got != want {
			t.Errorf("unix.SYS_* witness %q = %d missing or mismatched in NativeArch (%s): got (%d, %v)", name, want, native.Name, got, ok)
		}
	}
}

func commonUnixSyscalls() map[string]uint32 {
	return map[string]uint32{
		"acct":              unix.SYS_ACCT,
		"add_key":           unix.SYS_ADD_KEY,
		"adjtimex":          unix.SYS_ADJTIMEX,
		"bpf":               unix.SYS_BPF,
		"chroot":            unix.SYS_CHROOT,
		"clock_adjtime":     unix.SYS_CLOCK_ADJTIME,
		"clock_settime":     unix.SYS_CLOCK_SETTIME,
		"close":             unix.SYS_CLOSE,
		"delete_module":     unix.SYS_DELETE_MODULE,
		"finit_module":      unix.SYS_FINIT_MODULE,
		"fsconfig":          unix.SYS_FSCONFIG,
		"fsmount":           unix.SYS_FSMOUNT,
		"fsopen":            unix.SYS_FSOPEN,
		"fspick":            unix.SYS_FSPICK,
		"getpid":            unix.SYS_GETPID,
		"init_module":       unix.SYS_INIT_MODULE,
		"io_uring_enter":    unix.SYS_IO_URING_ENTER,
		"io_uring_register": unix.SYS_IO_URING_REGISTER,
		"io_uring_setup":    unix.SYS_IO_URING_SETUP,
		"kexec_load":        unix.SYS_KEXEC_LOAD,
		"keyctl":            unix.SYS_KEYCTL,
		"mount":             unix.SYS_MOUNT,
		"mount_setattr":     unix.SYS_MOUNT_SETATTR,
		"move_mount":        unix.SYS_MOVE_MOUNT,
		"open_tree":         unix.SYS_OPEN_TREE,
		"open_tree_attr":    unix.SYS_OPEN_TREE_ATTR,
		"perf_event_open":   unix.SYS_PERF_EVENT_OPEN,
		"pidfd_getfd":       unix.SYS_PIDFD_GETFD,
		"pivot_root":        unix.SYS_PIVOT_ROOT,
		"process_vm_readv":  unix.SYS_PROCESS_VM_READV,
		"process_vm_writev": unix.SYS_PROCESS_VM_WRITEV,
		"ptrace":            unix.SYS_PTRACE,
		"quotactl":          unix.SYS_QUOTACTL,
		"quotactl_fd":       unix.SYS_QUOTACTL_FD,
		"read":              unix.SYS_READ,
		"reboot":            unix.SYS_REBOOT,
		"request_key":       unix.SYS_REQUEST_KEY,
		"setdomainname":     unix.SYS_SETDOMAINNAME,
		"sethostname":       unix.SYS_SETHOSTNAME,
		"setns":             unix.SYS_SETNS,
		"settimeofday":      unix.SYS_SETTIMEOFDAY,
		"socket":            unix.SYS_SOCKET,
		"socketpair":        unix.SYS_SOCKETPAIR,
		"swapoff":           unix.SYS_SWAPOFF,
		"swapon":            unix.SYS_SWAPON,
		"umount2":           unix.SYS_UMOUNT2,
		"uname":             unix.SYS_UNAME,
		"unshare":           unix.SYS_UNSHARE,
		"userfaultfd":       unix.SYS_USERFAULTFD,
		"write":             unix.SYS_WRITE,
	}
}

func TestArchGuardVM(t *testing.T) {
	if insns := ArchGuardInstructions(Arch{}); insns != nil {
		t.Fatalf("ArchGuardInstructions(zero) = %v, want nil", insns)
	}
	if err := LoadArchGuard(Arch{}); err == nil || !strings.Contains(err.Error(), "invalid architecture") {
		t.Fatalf("LoadArchGuard(zero) = %v, want invalid architecture error", err)
	}

	arches := SupportedArches()
	for _, a := range arches {
		t.Run(a.Name, func(t *testing.T) {
			insns := ArchGuardInstructions(a)
			if len(insns) == 0 {
				t.Fatal("ArchGuardInstructions returned empty program")
			}
			// Native syscalls are allowed.
			for _, nr := range []uint32{0, 1, 41, 63, 471} {
				if got := runSeccompVM(t, insns, nr, a.AuditID, [6]uint64{}); got != ActionAllow {
					t.Fatalf("native syscall nr=%d on %s: got %#x, want ActionAllow (%#x)", nr, a.Name, got, ActionAllow)
				}
			}
			// Every foreign architecture (and bogus audit IDs) is killed.
			for _, other := range arches {
				if other.AuditID == a.AuditID {
					continue
				}
				if got := runSeccompVM(t, insns, 0, other.AuditID, [6]uint64{}); got != ActionKillProcess {
					t.Fatalf("foreign arch %s (%#x) under %s guard: got %#x, want ActionKillProcess (%#x)", other.Name, other.AuditID, a.Name, got, ActionKillProcess)
				}
			}
			for _, bogus := range []uint32{0, 0xffffffff, a.AuditID ^ 1} {
				if got := runSeccompVM(t, insns, 0, bogus, [6]uint64{}); got != ActionKillProcess {
					t.Fatalf("bogus arch %#x under %s guard: got %#x, want ActionKillProcess", bogus, a.Name, got)
				}
			}
			// On x86_64, x32-bit syscalls under AUDIT_ARCH_X86_64 are killed.
			if a == ArchX86_64() {
				for _, x32nr := range []uint32{x32SyscallBit, x32SyscallBit | 59, x32SyscallBit | 520, 0xffffffff} {
					if got := runSeccompVM(t, insns, x32nr, a.AuditID, [6]uint64{}); got != ActionKillProcess {
						t.Fatalf("x32 nr=%#x under x86_64 guard: got %#x, want ActionKillProcess", x32nr, got)
					}
				}
				if got := runSeccompVM(t, insns, x32SyscallBit-1, a.AuditID, [6]uint64{}); got != ActionAllow {
					t.Fatalf("highest non-x32 nr=%#x under x86_64 guard: got %#x, want ActionAllow", x32SyscallBit-1, got)
				}
			}
		})
	}
}

func TestSeccompPolicyVMAcrossAllArches(t *testing.T) {
	refusedNet := ErrnoAction(unix.EAFNOSUPPORT)

	for _, a := range SupportedArches() {
		t.Run(a.Name, func(t *testing.T) {
			pol := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups: []SyscallGroup{
					{
						Action: ActionErrno,
						Names:  []string{"mount", "umount2", "ptrace", "bpf", "uname"},
					},
					{
						Action: refusedNet,
						Conditionals: []ConditionalSyscall{
							{Name: "socket", Conditions: []ArgCondition{{Argument: 0, Op: NotEqual, Value: unix.AF_UNIX}}},
							{Name: "socketpair", Conditions: []ArgCondition{{Argument: 0, Op: NotEqual, Value: unix.AF_UNIX}}},
						},
					},
				},
			}
			if _, hasSocketcall := a.SyscallNum("socketcall"); hasSocketcall {
				pol.Groups = append(pol.Groups, SyscallGroup{
					Action: refusedNet,
					Conditionals: []ConditionalSyscall{
						{Name: "socketcall", Conditions: []ArgCondition{{Argument: 0, Op: Equal, Value: 1}}},
						{Name: "socketcall", Conditions: []ArgCondition{{Argument: 0, Op: Equal, Value: 8}}},
					},
				})
			}

			insns, err := pol.Assemble(a)
			if err != nil {
				t.Fatalf("Assemble(%s): %v", a.Name, err)
			}

			// Unconditional denials return EPERM.
			for _, denied := range []string{"mount", "umount2", "ptrace", "bpf", "uname"} {
				nr, _ := a.SyscallNum(denied)
				if got := runSeccompVM(t, insns, nr, a.AuditID, [6]uint64{}); got != ActionErrno {
					t.Errorf("%s %s (nr=%d): got %#x, want ActionErrno (%#x)", a.Name, denied, nr, got, ActionErrno)
				}
			}

			// Unlisted syscalls return ActionAllow.
			for _, allowed := range []string{"read", "write", "close", "getpid"} {
				nr, _ := a.SyscallNum(allowed)
				if got := runSeccompVM(t, insns, nr, a.AuditID, [6]uint64{99, 88}); got != ActionAllow {
					t.Errorf("%s %s (nr=%d): got %#x, want ActionAllow (%#x)", a.Name, allowed, nr, got, ActionAllow)
				}
			}

			// Foreign arch returns DefaultAction; x86_64 x32 returns ENOSYS.
			if got := runSeccompVM(t, insns, 0, a.AuditID^0xff, [6]uint64{}); got != ActionAllow {
				t.Errorf("%s foreign arch: got %#x, want DefaultAction (%#x)", a.Name, got, ActionAllow)
			}
			if a == ArchX86_64() {
				mountNR, _ := a.SyscallNum("mount")
				if got := runSeccompVM(t, insns, x32SyscallBit|mountNR, a.AuditID, [6]uint64{}); got != ErrnoAction(unix.ENOSYS) {
					t.Errorf("x86_64 x32 syscall: got %#x, want ENOSYS (%#x)", got, ErrnoAction(unix.ENOSYS))
				}
			}

			// Conditional AF_UNIX check on socket and socketpair, including
			// 64-bit upper-word smuggling attempts.
			for _, sockName := range []string{"socket", "socketpair"} {
				nr, _ := a.SyscallNum(sockName)
				if got := runSeccompVM(t, insns, nr, a.AuditID, [6]uint64{unix.AF_UNIX}); got != ActionAllow {
					t.Errorf("%s %s(AF_UNIX): got %#x, want ActionAllow", a.Name, sockName, got)
				}
				for _, badDomain := range []uint64{
					0,
					unix.AF_INET,
					unix.AF_INET6,
					unix.AF_NETLINK,
					unix.AF_PACKET,
					uint64(unix.AF_UNIX) | (1 << 32), // high=1, low=AF_UNIX
					uint64(unix.AF_UNIX) | (0x80000000 << 32), // high=0x80000000, low=AF_UNIX
					0xffffffff_00000001,                       // high=0xffffffff, low=AF_UNIX
					0x00000001_00000002,                       // high=1, low=AF_INET
				} {
					if got := runSeccompVM(t, insns, nr, a.AuditID, [6]uint64{badDomain}); got != refusedNet {
						t.Errorf("%s %s(domain=%#x): got %#x, want EAFNOSUPPORT (%#x)", a.Name, sockName, badDomain, got, refusedNet)
					}
				}
			}

			// i386 socketcall subcall filtering: 1 (SYS_SOCKET) and 8 (SYS_SOCKETPAIR)
			// refused with EAFNOSUPPORT; other subcalls (connect=3, getsockname=6, etc.) allowed.
			if scNR, ok := a.SyscallNum("socketcall"); ok {
				for _, deniedSub := range []uint64{1, 8} {
					if got := runSeccompVM(t, insns, scNR, a.AuditID, [6]uint64{deniedSub}); got != refusedNet {
						t.Errorf("%s socketcall(%d): got %#x, want EAFNOSUPPORT (%#x)", a.Name, deniedSub, got, refusedNet)
					}
				}
				for _, allowedSub := range []uint64{0, 2, 3, 4, 5, 6, 7, 9, 18, (1 << 32) | 1, (1 << 32) | 8} {
					if got := runSeccompVM(t, insns, scNR, a.AuditID, [6]uint64{allowedSub}); got != ActionAllow {
						t.Errorf("%s socketcall(%#x): got %#x, want ActionAllow", a.Name, allowedSub, got)
					}
				}
			}
		})
	}
}

func evalPolicyOracle(a Arch, p SeccompPolicy, nr, auditArch uint32, args [6]uint64) uint32 {
	if auditArch != a.AuditID {
		return p.DefaultAction
	}
	if a.AuditID == unix.AUDIT_ARCH_X86_64 && nr&x32SyscallBit != 0 {
		return ErrnoAction(unix.ENOSYS)
	}
	for _, g := range p.Groups {
		for _, name := range g.Names {
			if num, ok := a.SyscallNum(name); ok && num == nr {
				return g.Action
			}
		}
		for _, cs := range g.Conditionals {
			num, ok := a.SyscallNum(cs.Name)
			if !ok || num != nr {
				continue
			}
			allMatch := true
			for _, c := range cs.Conditions {
				arg := args[c.Argument]
				var okCond bool
				switch c.Op {
				case Equal:
					okCond = arg == c.Value
				case NotEqual:
					okCond = arg != c.Value
				}
				if !okCond {
					allMatch = false
					break
				}
			}
			if allMatch {
				return g.Action
			}
		}
	}
	return p.DefaultAction
}

// TestSeccompPolicyDifferentialAndRegAClobber checks compiled BPF programs
// against an independent Go reference evaluator across multi-argument 64-bit
// boundaries and specifically exercises the register-A reload invariant when
// a failed argument check leaves register A equal to a later rule's syscall
// number.
func TestSeccompPolicyDifferentialAndRegAClobber(t *testing.T) {
	const (
		valA = 0x01020304_05060708
		valB = 0x00000000_deadbeef
		valC = 0xcafebabe_00000000
	)
	probeVals := []uint64{
		0,
		1,
		0x05060708,          // matches low 32 bits of valA only
		0x01020304_00000000, // matches high 32 bits of valA only
		valA,
		valA ^ 1,
		valA ^ (1 << 32),
		valB,
		valB | (1 << 32),
		valC,
		valC | 1,
		0xffffffff,
		1 << 32,
		0xffffffff_ffffffff,
	}

	for _, a := range SupportedArches() {
		t.Run(a.Name, func(t *testing.T) {
			readNR, _ := a.SyscallNum("read")
			writeNR, _ := a.SyscallNum("write")
			mountNR, _ := a.SyscallNum("mount")
			closeNR, _ := a.SyscallNum("close")

			pol := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups: []SyscallGroup{
					{
						Action: ErrnoAction(unix.EACCES),
						Conditionals: []ConditionalSyscall{
							// Rule 1: read with 2 AND-ed conditions on args[0] and args[5].
							{
								Name: "read",
								Conditions: []ArgCondition{
									{Argument: 0, Op: Equal, Value: valA},
									{Argument: 5, Op: NotEqual, Value: valB},
								},
							},
							// Rule 2: second OR branch on read checking args[2] == valC.
							{
								Name: "read",
								Conditions: []ArgCondition{
									{Argument: 2, Op: Equal, Value: valC},
								},
							},
						},
					},
					{
						// Rule 3: unconditional mount and conditional write following
						// conditional read rules — if failed read rules did not reload
						// seccomp_data.nr into register A, passing mountNR or writeNR
						// in read's arguments would false-match this group!
						Action: ErrnoAction(unix.EXDEV),
						Names:  []string{"mount"},
						Conditionals: []ConditionalSyscall{
							{
								Name: "write",
								Conditions: []ArgCondition{
									{Argument: 1, Op: NotEqual, Value: valA},
									{Argument: 4, Op: Equal, Value: valB},
								},
							},
						},
					},
				},
			}

			insns, err := pol.Assemble(a)
			if err != nil {
				t.Fatalf("Assemble: %v", err)
			}

			// Specifically test register-clobber adversarial inputs where read's
			// arguments carry mountNR and writeNR in both low and high words.
			clobberArgs := [][6]uint64{
				{uint64(mountNR), uint64(writeNR), uint64(mountNR), 0, valB, uint64(mountNR)},
				{valA, 0, uint64(mountNR), 0, 0, valB}, // passes arg0 == valA, fails arg5 != valB leaving valB in regA
				{uint64(writeNR), 0, 0, 0, valB, 0},
			}
			for _, args := range clobberArgs {
				for _, nr := range []uint32{readNR, writeNR, mountNR, closeNR} {
					got := runSeccompVM(t, insns, nr, a.AuditID, args)
					want := evalPolicyOracle(a, pol, nr, a.AuditID, args)
					if got != want {
						t.Fatalf("%s clobber check nr=%d args=%#x: got %#x, want %#x", a.Name, nr, args, got, want)
					}
				}
			}

			// Combinatorial sweep across 64-bit high/low word boundaries.
			for _, v0 := range probeVals {
				for _, v2 := range []uint64{0, valC, valC | 1, uint64(mountNR)} {
					for _, v5 := range []uint64{0, valB, valB | (1 << 32)} {
						args := [6]uint64{v0, v0, v2, 0, v5, v5}
						for _, nr := range []uint32{readNR, writeNR, mountNR, closeNR} {
							got := runSeccompVM(t, insns, nr, a.AuditID, args)
							want := evalPolicyOracle(a, pol, nr, a.AuditID, args)
							if got != want {
								t.Fatalf("%s differential nr=%d args=%#x: got %#x, want %#x", a.Name, nr, args, got, want)
							}
						}
					}
				}
			}
		})
	}
}

// TestEmitUnconditionalNumsChunkBoundary exercises the 255-instruction
// short-jump chunk boundary (254, 255, 256, and 520 syscalls) directly in
// bpf.VM so multi-chunk emission cannot overflow uint8 SkipTrue.
func TestEmitUnconditionalNumsChunkBoundary(t *testing.T) {
	for _, count := range []int{1, 2, 254, 255, 256, 520} {
		t.Run(fmt.Sprintf("count=%d", count), func(t *testing.T) {
			nums := make([]uint32, count)
			for i := range nums {
				nums[i] = uint32(1000 + i*2)
			}
			var insns []bpf.Instruction
			insns = append(insns, bpf.LoadAbsolute{Off: seccompOffNR, Size: seccompWordSize})
			insns = emitUnconditionalNums(insns, nums, ActionErrno)
			insns = append(insns, bpf.RetConstant{Val: ActionAllow})

			for _, n := range []uint32{999, 1000, 1001, 1000 + uint32((count/2)*2), 1000 + uint32((count-1)*2), 1000 + uint32(count*2)} {
				got := runSeccompVM(t, insns, n, unix.AUDIT_ARCH_X86_64, [6]uint64{})
				want := ActionAllow
				if n >= 1000 && n < 1000+uint32(count*2) && (n-1000)%2 == 0 {
					want = ActionErrno
				}
				if got != want {
					t.Fatalf("count=%d nr=%d: got %#x, want %#x", count, n, got, want)
				}
			}
		})
	}
}

func TestSeccompPolicyValidationErrors(t *testing.T) {
	validGroup := []SyscallGroup{{Action: ActionErrno, Names: []string{"uname"}}}
	manyConds := make([]ArgCondition, maxCondsPerRule+1)
	for i := range manyConds {
		manyConds[i] = ArgCondition{Argument: 0, Op: NotEqual, Value: uint64(i)}
	}

	cases := []struct {
		name   string
		arch   Arch
		policy SeccompPolicy
		substr string
	}{
		{
			name:   "zero_arch",
			arch:   Arch{},
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: validGroup},
			substr: "invalid architecture",
		},
		{
			name:   "forged_arch_audit_id",
			arch:   Arch{Name: "x86_64", AuditID: unix.AUDIT_ARCH_I386, kind: archX86_64},
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: validGroup},
			substr: "invalid architecture",
		},
		{
			name:   "zero_default_action",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: 0, Groups: validGroup},
			substr: "default action",
		},
		{
			name:   "zero_errno_default_action",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ErrnoAction(0), Groups: validGroup},
			substr: "non-zero errno",
		},
		{
			name:   "errno_4096_group_action",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ErrnoAction(4096), Names: []string{"uname"}}}},
			substr: "exceeds maximum errno",
		},
		{
			name:   "errno_0x10000_no_zero_wrap",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ErrnoAction(0x10000), Names: []string{"uname"}}}},
			substr: "exceeds maximum errno",
		},
		{
			name:   "errno_0x10001_no_low16_wrap",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ErrnoAction(0x10001), Names: []string{"uname"}}}},
			substr: "exceeds maximum errno",
		},
		{
			name:   "excess_raw_errno_action",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: unix.SECCOMP_RET_ERRNO | 5000, Names: []string{"uname"}}}},
			substr: "exceeds maximum errno",
		},
		{
			name:   "empty_groups",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow},
			substr: "must not be empty",
		},
		{
			name:   "empty_single_group",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno}}},
			substr: "group 0 must not be empty",
		},
		{
			name:   "unknown_unconditional_syscall",
			arch:   ArchI386(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Names: []string{"kexec_file_load"}}}},
			substr: "unknown syscall",
		},
		{
			name:   "unknown_conditional_syscall",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Conditionals: []ConditionalSyscall{{Name: "socketcall", Conditions: []ArgCondition{{Argument: 0, Op: Equal, Value: 1}}}}}}},
			substr: "unknown syscall",
		},
		{
			name:   "time64_absent_on_aarch64",
			arch:   ArchAArch64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Names: []string{"clock_settime64"}}}},
			substr: "unknown syscall",
		},
		{
			name:   "duplicate_unconditional_syscall",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Names: []string{"uname", "uname"}}}},
			substr: "duplicate syscall",
		},
		{
			name: "conflict_unconditional_and_conditional",
			arch: ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{
				Action:       ActionErrno,
				Names:        []string{"socket"},
				Conditionals: []ConditionalSyscall{{Name: "socket", Conditions: []ArgCondition{{Argument: 0, Op: NotEqual, Value: unix.AF_UNIX}}}},
			}}},
			substr: "unconditional and conditional",
		},
		{
			name:   "empty_conditions",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Conditionals: []ConditionalSyscall{{Name: "socket"}}}}},
			substr: "no conditions",
		},
		{
			name:   "too_many_conditions",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Conditionals: []ConditionalSyscall{{Name: "socket", Conditions: manyConds}}}}},
			substr: "exceeds",
		},
		{
			name:   "arg_index_out_of_range",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Conditionals: []ConditionalSyscall{{Name: "socket", Conditions: []ArgCondition{{Argument: 6, Op: Equal, Value: 0}}}}}}},
			substr: "out of range",
		},
		{
			name:   "invalid_condition_op",
			arch:   ArchX86_64(),
			policy: SeccompPolicy{DefaultAction: ActionAllow, Groups: []SyscallGroup{{Action: ActionErrno, Conditionals: []ConditionalSyscall{{Name: "socket", Conditions: []ArgCondition{{Argument: 0, Op: 0, Value: 0}}}}}}},
			substr: "invalid condition op",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.policy.Assemble(tc.arch); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("Assemble() error = %v, want substring %q", err, tc.substr)
			}
		})
	}
	if err := installFilter(nil); err == nil || !strings.Contains(err.Error(), "invalid BPF program length") {
		t.Fatalf("installFilter(nil) = %v, want invalid BPF program length error", err)
	}
	if err := installFilter(make([]unix.SockFilter, bpfMaxInsns+1)); err == nil || !strings.Contains(err.Error(), "invalid BPF program length") {
		t.Fatalf("installFilter(>bpfMaxInsns) = %v, want invalid BPF program length error", err)
	}
}

const seccompHelperEnv = "NSLINUX_SECCOMP_HELPER"

// TestLoadSeccompDeniesFilteredSyscall proves a loaded filter actually
// denies in the live kernel: a helper process (loading a filter is
// irreversible, so never in the test process) installs a policy denying
// uname unconditionally with EPERM and denying direct socket(2) calls
// whose 64-bit domain argument != AF_UNIX with EPERM, verifying both
// low-word and (on 64-bit hosts) high-word kernel argument inspection.
func TestLoadSeccompDeniesFilteredSyscall(t *testing.T) {
	if os.Getenv(seccompHelperEnv) == "1" {
		seccompHelper()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run", "^TestLoadSeccompDeniesFilteredSyscall$", "-test.v")
	cmd.Env = append(os.Environ(), seccompHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
}

func seccompHelper() {
	native, err := NativeArch()
	if err != nil {
		fmt.Fprintln(os.Stderr, "native arch:", err)
		os.Exit(2)
	}
	policy := SeccompPolicy{
		DefaultAction: ActionAllow,
		Groups: []SyscallGroup{
			{Action: ActionErrno, Names: []string{"uname"}},
			{
				Action: ActionErrno,
				Conditionals: []ConditionalSyscall{
					{Name: "socket", Conditions: []ArgCondition{{Argument: 0, Op: NotEqual, Value: unix.AF_UNIX}}},
				},
			},
		},
	}
	if err := LoadSeccomp(native, policy); err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(2)
	}
	var u unix.Utsname
	if err := unix.Uname(&u); !errors.Is(err, unix.EPERM) {
		fmt.Fprintf(os.Stderr, "uname returned %v, want EPERM\n", err)
		os.Exit(3)
	}
	// Issue SYS_SOCKET directly so i386 exercises the direct syscall rather
	// than glibc/x/sys socketcall multiplexing.
	fd, _, errno := unix.Syscall(unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "socket(AF_UNIX) failed: %v\n", errno)
		os.Exit(4)
	}
	_ = unix.Close(int(fd))

	if _, _, errno := unix.Syscall(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); errno != unix.EPERM {
		fmt.Fprintf(os.Stderr, "socket(AF_INET) errno = %v, want EPERM\n", errno)
		os.Exit(5)
	}

	// On 64-bit platforms, C's int family parameter in the kernel would
	// truncate (1<<32)|AF_UNIX to AF_UNIX and succeed if seccomp inspected
	// only the low 32 bits of seccomp_data.args[0].
	if unsafe.Sizeof(uintptr(0)) == 8 {
		smuggled64 := uint64(unix.AF_UNIX) | (uint64(1) << 32)
		if sfd, _, errno := unix.Syscall(unix.SYS_SOCKET, uintptr(smuggled64), unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); errno != unix.EPERM {
			if errno == 0 {
				_ = unix.Close(int(sfd))
			}
			fmt.Fprintf(os.Stderr, "socket(AF_UNIX | 1<<32) errno = %v, want EPERM\n", errno)
			os.Exit(6)
		}
	}
	os.Exit(0)
}

const unsyncHelperEnv = "NSLINUX_UNSYNC_HELPER"

// TestInstallRefusesUnsyncableThread pins the TSYNC contract: a thread
// already under a filter of its own cannot be synchronized, seccomp(2)
// reports it by returning its id with errno clear, and the install
// must read that as failure — otherwise the process would run with
// no filter anywhere while the verb reported success. A helper
// process pins a goroutine to a thread, installs a private allow-all
// filter there without TSYNC, and then asks for a TSYNC install from
// another thread.
func TestInstallRefusesUnsyncableThread(t *testing.T) {
	if os.Getenv(unsyncHelperEnv) == "1" {
		unsyncHelper()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestInstallRefusesUnsyncableThread$", "-test.v")
	cmd.Env = append(os.Environ(), unsyncHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
}

func unsyncHelper() {
	raw, err := bpf.Assemble([]bpf.Instruction{bpf.RetConstant{Val: ActionAllow}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "assemble:", err)
		os.Exit(2)
	}
	allowAll := []unix.SockFilter{{Code: raw[0].Op, Jt: raw[0].Jt, Jf: raw[0].Jf, K: raw[0].K}}

	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread() // never unlocked: the thread holds its filter for the process's life
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			fmt.Fprintln(os.Stderr, "sibling no_new_privs:", err)
			os.Exit(2)
		}
		fprog := unix.SockFprog{Len: uint16(len(allowAll)), Filter: &allowAll[0]}
		if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); errno != 0 {
			fmt.Fprintln(os.Stderr, "sibling install:", errno)
			os.Exit(2)
		}
		close(ready)
		select {} // hold the thread, filter and all
	}()
	<-ready
	native, err := NativeArch()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	err = LoadArchGuard(native)
	if err == nil || !strings.Contains(err.Error(), "could not be synchronized") {
		fmt.Fprintf(os.Stderr, "TSYNC install beside an unsyncable thread returned %v, want a synchronization failure\n", err)
		os.Exit(3)
	}
	os.Exit(0)
}

// The kill-process action probe answers on every kernel this package
// supports (4.14 and later): filters with the action exist here.
func TestKillProcessAvailable(t *testing.T) {
	if err := KillProcessAvailable(); err != nil {
		t.Fatalf("on a kernel with seccomp filters: %v", err)
	}
}

// Ensure ErrnoAction preserves valid errnos up to 4095 and saturates
// out-of-range values so high bits cannot wrap modulo 65536 into [0, 4095].
func TestErrnoActionEncoding(t *testing.T) {
	if ActionErrno != ErrnoAction(syscall.EPERM) {
		t.Fatalf("ActionErrno = %#x, want ErrnoAction(EPERM) = %#x", ActionErrno, ErrnoAction(syscall.EPERM))
	}
	if got := ErrnoAction(unix.EAFNOSUPPORT); got != (unix.SECCOMP_RET_ERRNO | uint32(unix.EAFNOSUPPORT)) {
		t.Fatalf("ErrnoAction(EAFNOSUPPORT) = %#x, want %#x", got, unix.SECCOMP_RET_ERRNO|uint32(unix.EAFNOSUPPORT))
	}

	maxValid := ErrnoAction(syscall.Errno(seccompMaxErrno))
	if want := unix.SECCOMP_RET_ERRNO | seccompMaxErrno; maxValid != want {
		t.Fatalf("ErrnoAction(4095) = %#x, want %#x", maxValid, want)
	}
	arch := ArchX86_64()
	polMax := SeccompPolicy{
		DefaultAction: ActionAllow,
		Groups:        []SyscallGroup{{Action: maxValid, Names: []string{"uname"}}},
	}
	insns, err := polMax.Assemble(arch)
	if err != nil {
		t.Fatalf("Assemble with ErrnoAction(4095): %v", err)
	}
	unameNR, _ := arch.SyscallNum("uname")
	if got := runSeccompVM(t, insns, unameNR, arch.AuditID, [6]uint64{}); got != (unix.SECCOMP_RET_ERRNO | 4095) {
		t.Fatalf("VM verdict for ErrnoAction(4095) = %#x, want %#x", got, unix.SECCOMP_RET_ERRNO|4095)
	}

	negOne := -1
	rejected := []struct {
		name   string
		errno  syscall.Errno
		substr string
	}{
		{name: "zero", errno: 0, substr: "non-zero errno"},
		{name: "4096", errno: 4096, substr: "exceeds maximum errno"},
		{name: "0x10000", errno: 0x10000, substr: "exceeds maximum errno"},
		{name: "0x10001", errno: 0x10001, substr: "exceeds maximum errno"},
		{name: "negative_converted", errno: syscall.Errno(negOne), substr: "exceeds maximum errno"},
	}
	if unsafe.Sizeof(syscall.Errno(0)) == 8 {
		hiWrap := (uint64(1) << 32) | 1
		rejected = append(rejected, struct {
			name   string
			errno  syscall.Errno
			substr string
		}{name: "1<<32|1", errno: syscall.Errno(hiWrap), substr: "exceeds maximum errno"})
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			act := ErrnoAction(tc.errno)
			polGroup := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups:        []SyscallGroup{{Action: act, Names: []string{"uname"}}},
			}
			if _, err := polGroup.Assemble(arch); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("group ErrnoAction(%#x) -> %#x: Assemble error = %v, want substring %q", uint64(tc.errno), act, err, tc.substr)
			}
			polDefault := SeccompPolicy{
				DefaultAction: act,
				Groups:        []SyscallGroup{{Action: ActionErrno, Names: []string{"uname"}}},
			}
			if _, err := polDefault.Assemble(arch); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("default ErrnoAction(%#x) -> %#x: Assemble error = %v, want substring %q", uint64(tc.errno), act, err, tc.substr)
			}
		})
	}
}

// TestMaxCondsPerRuleBoundary exercises a maxCondsPerRule (60-condition)
// ConditionalSyscall followed by later rules (moreRulesFollow = true,
// skipAll = 242, first failTarget jump = 239) in bpf.VM across match,
// condition-mismatch fallthrough, and syscall-mismatch fallthrough, alongside
// rejection of 61 conditions.
func TestMaxCondsPerRuleBoundary(t *testing.T) {
	matchArgs := [6]uint64{
		0x11223344_55667788,
		0x99aabbcc_ddeeff00,
		0x01020304_05060708,
		0xfedcba98_76543210,
		0x00000001_00000002,
		0x80000000_00000001,
	}
	conds60 := make([]ArgCondition, maxCondsPerRule)
	conds60[0] = ArgCondition{Argument: 0, Op: Equal, Value: matchArgs[0]}
	for i := 1; i < maxCondsPerRule-1; i++ {
		arg := uint32(i % 5) // arguments 0..4; argument 5 is reserved for the 60th condition
		if i%2 == 0 {
			conds60[i] = ArgCondition{Argument: arg, Op: Equal, Value: matchArgs[arg]}
		} else {
			conds60[i] = ArgCondition{Argument: arg, Op: NotEqual, Value: matchArgs[arg] ^ (uint64(i) << 16)}
		}
	}
	conds60[maxCondsPerRule-1] = ArgCondition{Argument: 5, Op: Equal, Value: matchArgs[5]}

	conds61 := make([]ArgCondition, maxCondsPerRule+1)
	copy(conds61, conds60)
	conds61[maxCondsPerRule] = ArgCondition{Argument: 5, Op: NotEqual, Value: 0}

	actRule1 := ErrnoAction(unix.EACCES)
	actRule2Write := ErrnoAction(unix.EBUSY)
	actRule3ReadFallback := ErrnoAction(unix.EXDEV)

	for _, a := range SupportedArches() {
		t.Run(a.Name, func(t *testing.T) {
			pol := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups: []SyscallGroup{
					{
						Action: actRule1,
						Conditionals: []ConditionalSyscall{
							{Name: "read", Conditions: conds60},
						},
					},
					{
						Action: actRule2Write,
						Names:  []string{"write"},
					},
					{
						Action: actRule3ReadFallback,
						Conditionals: []ConditionalSyscall{
							{Name: "read", Conditions: []ArgCondition{{Argument: 4, Op: Equal, Value: matchArgs[4]}}},
						},
					},
				},
			}
			insns, err := pol.Assemble(a)
			if err != nil {
				t.Fatalf("Assemble 60-condition rule on %s: %v", a.Name, err)
			}

			readNR, _ := a.SyscallNum("read")
			writeNR, _ := a.SyscallNum("write")
			closeNR, _ := a.SyscallNum("close")

			// Header is 6 insns on x86_64 (arch check + x32 check) and 4 on other arches.
			ruleBase := 4
			if a.AuditID == unix.AUDIT_ARCH_X86_64 {
				ruleBase = 6
			}
			wantEntryJump := bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: readNR, SkipTrue: 242}
			if insns[ruleBase] != wantEntryJump {
				t.Fatalf("rule entry insn = %+v, want %+v", insns[ruleBase], wantEntryJump)
			}
			wantFirstFailJump := bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(matchArgs[0] >> 32), SkipTrue: 239}
			if insns[ruleBase+2] != wantFirstFailJump {
				t.Fatalf("first failTarget jump = %+v, want %+v", insns[ruleBase+2], wantFirstFailJump)
			}

			failHiArg0 := matchArgs
			failHiArg0[0] = (uint64(writeNR) << 32) | uint64(uint32(matchArgs[0]))

			failLoArg0 := matchArgs
			failLoArg0[0] = (matchArgs[0] & 0xffffffff_00000000) | uint64(writeNR)

			failCond1NotEqual := matchArgs
			failCond1NotEqual[1] = matchArgs[1] ^ (1 << 16)

			failLastCond60 := matchArgs
			failLastCond60[5] ^= 1

			failBothReadRules := failHiArg0
			failBothReadRules[4] ^= 1

			probes := []struct {
				name string
				nr   uint32
				args [6]uint64
				want uint32
			}{
				{name: "match_all_60", nr: readNR, args: matchArgs, want: actRule1},
				{name: "fail_cond0_hi_jump239_fallthrough_rule3", nr: readNR, args: failHiArg0, want: actRule3ReadFallback},
				{name: "fail_cond0_lo_jump237_fallthrough_rule3", nr: readNR, args: failLoArg0, want: actRule3ReadFallback},
				{name: "fail_cond1_notequal_fallthrough_rule3", nr: readNR, args: failCond1NotEqual, want: actRule3ReadFallback},
				{name: "fail_cond59_60th_fallthrough_rule3", nr: readNR, args: failLastCond60, want: actRule3ReadFallback},
				{name: "fail_both_read_rules_default_allow", nr: readNR, args: failBothReadRules, want: ActionAllow},
				{name: "nr_mismatch_skip242_to_write_rule2", nr: writeNR, args: matchArgs, want: actRule2Write},
				{name: "nr_mismatch_skip242_unlisted_default_allow", nr: closeNR, args: matchArgs, want: ActionAllow},
			}
			for _, tc := range probes {
				got := runSeccompVM(t, insns, tc.nr, a.AuditID, tc.args)
				oracle := evalPolicyOracle(a, pol, tc.nr, a.AuditID, tc.args)
				if got != tc.want || got != oracle {
					t.Fatalf("%s %s: got %#x (oracle %#x), want %#x", a.Name, tc.name, got, oracle, tc.want)
				}
			}

			pol61 := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups: []SyscallGroup{
					{
						Action:       actRule1,
						Conditionals: []ConditionalSyscall{{Name: "read", Conditions: conds61}},
					},
					{
						Action: actRule2Write,
						Names:  []string{"write"},
					},
				},
			}
			if _, err := pol61.Assemble(a); err == nil || !strings.Contains(err.Error(), "exceeds 60 conditions") {
				t.Fatalf("Assemble 61-condition rule on %s = %v, want exceeds 60 conditions error", a.Name, err)
			}
		})
	}
}

// TestAssembleMaxInsnsBoundary verifies exact classic-BPF instruction-limit
// enforcement at len(insns) == 4096 (bpfMaxInsns, accepted and executable in
// bpf.VM) versus 4097 (bpfMaxInsns + 1, rejected).
func TestAssembleMaxInsnsBoundary(t *testing.T) {
	makeConds := func(n int, tag uint64) []ArgCondition {
		out := make([]ArgCondition, n)
		for i := range out {
			arg := uint32(i % 6)
			out[i] = ArgCondition{
				Argument: arg,
				Op:       Equal,
				Value:    (tag << 32) | uint64(arg+1),
			}
		}
		return out
	}

	// Sixteen 60-condition rules (16 * 243 = 3888 insns when followed by
	// another rule) plus one 49-condition rule (4*49 + 3 = 199 insns when
	// followed by another rule) emit 4087 instructions in Group 0.
	condRules := make([]ConditionalSyscall, 0, 17)
	for i := range 16 {
		condRules = append(condRules, ConditionalSyscall{
			Name:       "socket",
			Conditions: makeConds(maxCondsPerRule, uint64(i+1)),
		})
	}
	condRules = append(condRules, ConditionalSyscall{
		Name:       "socket",
		Conditions: makeConds(49, 99),
	})

	actCond := ErrnoAction(unix.EACCES)
	for _, a := range SupportedArches() {
		t.Run(a.Name, func(t *testing.T) {
			// Header + trailer is 7 insns on x86_64 (leaving 2 insns = 1
			// unconditional name) and 5 insns on other arches (leaving 4 insns
			// = 3 unconditional names) to land on exact 4096 instructions.
			tail4096 := []string{"uname", "mount", "ptrace"}
			if a.AuditID == unix.AUDIT_ARCH_X86_64 {
				tail4096 = []string{"uname"}
			}
			pol4096 := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups: []SyscallGroup{
					{Action: actCond, Conditionals: condRules},
					{Action: ActionErrno, Names: tail4096},
				},
			}
			insns, err := pol4096.Assemble(a)
			if err != nil {
				t.Fatalf("Assemble exact %d insns on %s: %v", bpfMaxInsns, a.Name, err)
			}
			if len(insns) != bpfMaxInsns {
				t.Fatalf("len(insns) = %d, want %d", len(insns), bpfMaxInsns)
			}
			if raw, err := bpf.Assemble(insns); err != nil || len(raw) != bpfMaxInsns {
				t.Fatalf("bpf.Assemble(4096 insns) = (len=%d, err=%v), want (len=%d, nil)", len(raw), err, bpfMaxInsns)
			}

			socketNR, _ := a.SyscallNum("socket")
			unameNR, _ := a.SyscallNum("uname")
			readNR, _ := a.SyscallNum("read")
			var matchRule17 [6]uint64
			for i := range matchRule17 {
				matchRule17[i] = (uint64(99) << 32) | uint64(i+1)
			}
			if got := runSeccompVM(t, insns, socketNR, a.AuditID, matchRule17); got != actCond {
				t.Fatalf("%s 4096-insn filter socket rule 17: got %#x, want %#x", a.Name, got, actCond)
			}
			if got := runSeccompVM(t, insns, socketNR, a.AuditID, [6]uint64{}); got != ActionAllow {
				t.Fatalf("%s 4096-insn filter socket mismatch: got %#x, want %#x", a.Name, got, ActionAllow)
			}
			if got := runSeccompVM(t, insns, unameNR, a.AuditID, [6]uint64{}); got != ActionErrno {
				t.Fatalf("%s 4096-insn filter uname: got %#x, want %#x", a.Name, got, ActionErrno)
			}
			if got := runSeccompVM(t, insns, readNR, a.AuditID, [6]uint64{}); got != ActionAllow {
				t.Fatalf("%s 4096-insn filter read: got %#x, want %#x", a.Name, got, ActionAllow)
			}

			// Adding one more unconditional syscall adds 1 JumpEqual instruction -> 4097.
			tail4097 := append(append([]string(nil), tail4096...), "bpf")
			pol4097 := SeccompPolicy{
				DefaultAction: ActionAllow,
				Groups: []SyscallGroup{
					{Action: actCond, Conditionals: condRules},
					{Action: ActionErrno, Names: tail4097},
				},
			}
			if _, err := pol4097.Assemble(a); err == nil || !strings.Contains(err.Error(), "assembled filter length 4097 exceeds classic-BPF limit 4096") {
				t.Fatalf("Assemble 4097 insns on %s = %v, want exact 4097 > 4096 limit error", a.Name, err)
			}
		})
	}
}
