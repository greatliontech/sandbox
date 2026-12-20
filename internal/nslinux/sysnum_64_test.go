//go:build linux && (amd64 || arm64)

package nslinux

import "golang.org/x/sys/unix"

func archSpecificUnixSyscalls() map[string]uint32 {
	return map[string]uint32{
		"kexec_file_load": unix.SYS_KEXEC_FILE_LOAD,
	}
}
