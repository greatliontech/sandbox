//go:build linux && arm

package nslinux

import "golang.org/x/sys/unix"

func archSpecificUnixSyscalls() map[string]uint32 {
	return map[string]uint32{
		"clock_adjtime64": unix.SYS_CLOCK_ADJTIME64,
		"clock_settime64": unix.SYS_CLOCK_SETTIME64,
		"kexec_file_load": unix.SYS_KEXEC_FILE_LOAD,
	}
}
