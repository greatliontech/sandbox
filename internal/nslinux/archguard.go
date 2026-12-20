//go:build linux

package nslinux

import (
	"fmt"
	"runtime"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type archKind uint8

const (
	archInvalid archKind = iota
	archX86_64
	archAArch64
	archI386
	archARM
)

// x32SyscallBit is __X32_SYSCALL_BIT on x86_64: x32 shares
// AUDIT_ARCH_X86_64 with the 64-bit ABI and distinguishes its syscall
// table by setting bit 30 on seccomp_data.nr.
const x32SyscallBit uint32 = 0x40000000

// Arch describes one Linux syscall ABI for seccomp filter assembly.
// Its syscall table is unexported so callers cannot mutate it.
type Arch struct {
	Name    string
	AuditID uint32
	kind    archKind
}

// ArchX86_64 returns the Linux x86_64 (amd64) syscall ABI descriptor.
func ArchX86_64() Arch {
	return Arch{Name: "x86_64", AuditID: unix.AUDIT_ARCH_X86_64, kind: archX86_64}
}

// ArchAArch64 returns the Linux aarch64 (arm64) syscall ABI descriptor.
func ArchAArch64() Arch {
	return Arch{Name: "aarch64", AuditID: unix.AUDIT_ARCH_AARCH64, kind: archAArch64}
}

// ArchI386 returns the Linux i386 (386) syscall ABI descriptor.
func ArchI386() Arch {
	return Arch{Name: "i386", AuditID: unix.AUDIT_ARCH_I386, kind: archI386}
}

// ArchARM returns the Linux 32-bit ARM EABI descriptor.
func ArchARM() Arch {
	return Arch{Name: "arm", AuditID: unix.AUDIT_ARCH_ARM, kind: archARM}
}

// SupportedArches returns every Linux syscall ABI descriptor supported
// for seccomp policy assembly.
func SupportedArches() [4]Arch {
	return [4]Arch{ArchX86_64(), ArchAArch64(), ArchI386(), ArchARM()}
}

// NativeArch returns the Linux syscall ABI descriptor for runtime.GOARCH.
func NativeArch() (Arch, error) {
	return archForGOARCH(runtime.GOARCH)
}

func archForGOARCH(goarch string) (Arch, error) {
	switch goarch {
	case "amd64":
		return ArchX86_64(), nil
	case "arm64":
		return ArchAArch64(), nil
	case "386":
		return ArchI386(), nil
	case "arm":
		return ArchARM(), nil
	default:
		return Arch{}, fmt.Errorf("unsupported arch: %s", goarch)
	}
}

// SyscallNum reports the Linux UAPI syscall number for name on a, if
// name exists on that ABI.
func (a Arch) SyscallNum(name string) (uint32, bool) {
	m := a.syscallMap()
	if m == nil {
		return 0, false
	}
	n, ok := m[name]
	return n, ok
}

func (a Arch) valid() bool {
	switch a.kind {
	case archX86_64:
		return a.AuditID == unix.AUDIT_ARCH_X86_64
	case archAArch64:
		return a.AuditID == unix.AUDIT_ARCH_AARCH64
	case archI386:
		return a.AuditID == unix.AUDIT_ARCH_I386
	case archARM:
		return a.AuditID == unix.AUDIT_ARCH_ARM
	default:
		return false
	}
}

func (a Arch) syscallMap() map[string]uint32 {
	if !a.valid() {
		return nil
	}
	switch a.kind {
	case archX86_64:
		return syscallsX86_64
	case archAArch64:
		return syscallsAArch64
	case archI386:
		return syscallsI386
	case archARM:
		return syscallsARM
	default:
		return nil
	}
}

// ArchGuardInstructions returns the classic-BPF program that kills the
// process on any syscall made through an ABI other than native's
// (including x32 syscalls under AUDIT_ARCH_X86_64) and allows native-ABI
// syscalls. Returns nil when native is not a valid supported Arch.
func ArchGuardInstructions(native Arch) []bpf.Instruction {
	if !native.valid() {
		return nil
	}
	if native.AuditID == unix.AUDIT_ARCH_X86_64 {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: seccompOffArch, Size: seccompWordSize},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: native.AuditID, SkipTrue: 1},
			bpf.RetConstant{Val: ActionKillProcess},
			bpf.LoadAbsolute{Off: seccompOffNR, Size: seccompWordSize},
			bpf.JumpIf{Cond: bpf.JumpBitsNotSet, Val: x32SyscallBit, SkipTrue: 1},
			bpf.RetConstant{Val: ActionKillProcess},
			bpf.RetConstant{Val: ActionAllow},
		}
	}
	return []bpf.Instruction{
		bpf.LoadAbsolute{Off: seccompOffArch, Size: seccompWordSize},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: native.AuditID, SkipTrue: 1},
		bpf.RetConstant{Val: ActionKillProcess},
		bpf.RetConstant{Val: ActionAllow},
	}
}

// LoadArchGuard installs a seccomp filter that kills the process at
// its first system call made through any syscall ABI other than
// native's (an i386 call from a 64-bit process via int 0x80, an x32
// call on x86_64, or a 32-bit payload on a 64-bit kernel). A policy
// filter assembled for the native ABI lets foreign-ABI calls through
// untouched, so without this guard every denial it states is a denial
// of one ABI out of the two the kernel exposes. Filters stack and the
// most severe verdict wins, so the guard composes with any policy
// loaded before or after it for the same Arch value. Installed on
// every thread (TSYNC), no_new_privs set, a partial sync refused
// (installFilter). Irreversible. Kernel preconditions:
// CONFIG_SECCOMP_FILTER; SECCOMP_RET_KILL_PROCESS since 4.14.
func LoadArchGuard(native Arch) error {
	insns := ArchGuardInstructions(native)
	if len(insns) == 0 {
		return fmt.Errorf("seccomp arch guard: invalid architecture %q (%#x)", native.Name, native.AuditID)
	}
	if err := assembleAndInstall(insns); err != nil {
		return fmt.Errorf("seccomp arch guard: %w", err)
	}
	return nil
}

// Linux UAPI syscall tables for supported architectures, matching
// golang.org/x/sys/unix zsysnum_linux_{amd64,arm64,386,arm}.go.
var syscallsX86_64 = map[string]uint32{
	"acct":              163,
	"add_key":           248,
	"adjtimex":          159,
	"bpf":               321,
	"chroot":            161,
	"clock_adjtime":     305,
	"clock_settime":     227,
	"close":             3,
	"delete_module":     176,
	"finit_module":      313,
	"fsconfig":          431,
	"fsmount":           432,
	"fsopen":            430,
	"fspick":            433,
	"getpid":            39,
	"init_module":       175,
	"io_uring_enter":    426,
	"io_uring_register": 427,
	"io_uring_setup":    425,
	"kexec_file_load":   320,
	"kexec_load":        246,
	"keyctl":            250,
	"mount":             165,
	"mount_setattr":     442,
	"move_mount":        429,
	"open_tree":         428,
	"open_tree_attr":    467,
	"perf_event_open":   298,
	"pidfd_getfd":       438,
	"pivot_root":        155,
	"process_vm_readv":  310,
	"process_vm_writev": 311,
	"ptrace":            101,
	"quotactl":          179,
	"quotactl_fd":       443,
	"read":              0,
	"reboot":            169,
	"request_key":       249,
	"setdomainname":     171,
	"sethostname":       170,
	"setns":             308,
	"settimeofday":      164,
	"socket":            41,
	"socketpair":        53,
	"swapoff":           168,
	"swapon":            167,
	"umount2":           166,
	"uname":             63,
	"unshare":           272,
	"userfaultfd":       323,
	"write":             1,
}

var syscallsAArch64 = map[string]uint32{
	"acct":              89,
	"add_key":           217,
	"adjtimex":          171,
	"bpf":               280,
	"chroot":            51,
	"clock_adjtime":     266,
	"clock_settime":     112,
	"close":             57,
	"delete_module":     106,
	"finit_module":      273,
	"fsconfig":          431,
	"fsmount":           432,
	"fsopen":            430,
	"fspick":            433,
	"getpid":            172,
	"init_module":       105,
	"io_uring_enter":    426,
	"io_uring_register": 427,
	"io_uring_setup":    425,
	"kexec_file_load":   294,
	"kexec_load":        104,
	"keyctl":            219,
	"mount":             40,
	"mount_setattr":     442,
	"move_mount":        429,
	"open_tree":         428,
	"open_tree_attr":    467,
	"perf_event_open":   241,
	"pidfd_getfd":       438,
	"pivot_root":        41,
	"process_vm_readv":  270,
	"process_vm_writev": 271,
	"ptrace":            117,
	"quotactl":          60,
	"quotactl_fd":       443,
	"read":              63,
	"reboot":            142,
	"request_key":       218,
	"setdomainname":     162,
	"sethostname":       161,
	"setns":             268,
	"settimeofday":      170,
	"socket":            198,
	"socketpair":        199,
	"swapoff":           225,
	"swapon":            224,
	"umount2":           39,
	"uname":             160,
	"unshare":           97,
	"userfaultfd":       282,
	"write":             64,
}

var syscallsI386 = map[string]uint32{
	"acct":              51,
	"add_key":           286,
	"adjtimex":          124,
	"bpf":               357,
	"chroot":            61,
	"clock_adjtime":     343,
	"clock_adjtime64":   405,
	"clock_settime":     264,
	"clock_settime64":   404,
	"close":             6,
	"delete_module":     129,
	"finit_module":      350,
	"fsconfig":          431,
	"fsmount":           432,
	"fsopen":            430,
	"fspick":            433,
	"getpid":            20,
	"init_module":       128,
	"io_uring_enter":    426,
	"io_uring_register": 427,
	"io_uring_setup":    425,
	"kexec_load":        283,
	"keyctl":            288,
	"mount":             21,
	"mount_setattr":     442,
	"move_mount":        429,
	"open_tree":         428,
	"open_tree_attr":    467,
	"perf_event_open":   336,
	"pidfd_getfd":       438,
	"pivot_root":        217,
	"process_vm_readv":  347,
	"process_vm_writev": 348,
	"ptrace":            26,
	"quotactl":          131,
	"quotactl_fd":       443,
	"read":              3,
	"reboot":            88,
	"request_key":       287,
	"setdomainname":     121,
	"sethostname":       74,
	"setns":             346,
	"settimeofday":      79,
	"socket":            359,
	"socketcall":        102,
	"socketpair":        360,
	"stime":             25,
	"swapoff":           115,
	"swapon":            87,
	"umount":            22,
	"umount2":           52,
	"uname":             122,
	"unshare":           310,
	"userfaultfd":       374,
	"write":             4,
}

var syscallsARM = map[string]uint32{
	"acct":              51,
	"add_key":           309,
	"adjtimex":          124,
	"bpf":               386,
	"chroot":            61,
	"clock_adjtime":     372,
	"clock_adjtime64":   405,
	"clock_settime":     262,
	"clock_settime64":   404,
	"close":             6,
	"delete_module":     129,
	"finit_module":      379,
	"fsconfig":          431,
	"fsmount":           432,
	"fsopen":            430,
	"fspick":            433,
	"getpid":            20,
	"init_module":       128,
	"io_uring_enter":    426,
	"io_uring_register": 427,
	"io_uring_setup":    425,
	"kexec_file_load":   401,
	"kexec_load":        347,
	"keyctl":            311,
	"mount":             21,
	"mount_setattr":     442,
	"move_mount":        429,
	"open_tree":         428,
	"open_tree_attr":    467,
	"perf_event_open":   364,
	"pidfd_getfd":       438,
	"pivot_root":        218,
	"process_vm_readv":  376,
	"process_vm_writev": 377,
	"ptrace":            26,
	"quotactl":          131,
	"quotactl_fd":       443,
	"read":              3,
	"reboot":            88,
	"request_key":       310,
	"setdomainname":     121,
	"sethostname":       74,
	"setns":             375,
	"settimeofday":      79,
	"socket":            281,
	"socketpair":        288,
	"swapoff":           115,
	"swapon":            87,
	"umount2":           52,
	"uname":             122,
	"unshare":           337,
	"userfaultfd":       388,
	"write":             4,
}
