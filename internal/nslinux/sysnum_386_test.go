//go:build linux && 386

package nslinux

import "golang.org/x/sys/unix"

func archSpecificUnixSyscalls() map[string]uint32 {
	return map[string]uint32{
		"clock_adjtime64": unix.SYS_CLOCK_ADJTIME64,
		"clock_settime64": unix.SYS_CLOCK_SETTIME64,
		"socketcall":      unix.SYS_SOCKETCALL,
		"stime":           unix.SYS_STIME,
		"umount":          unix.SYS_UMOUNT,
	}
}
