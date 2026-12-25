//go:build linux

package sandbox

import (
	"runtime"
	"syscall"
	"unsafe"
)

type preparedExec struct {
	argv0p *byte
	argvp  []*byte
	envvp  []*byte
}

func prepareExec(cmd string, argv, envv []string) (preparedExec, error) {
	argv0p, err := syscall.BytePtrFromString(cmd)
	if err != nil {
		return preparedExec{}, err
	}
	argvp, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return preparedExec{}, err
	}
	envvp, err := syscall.SlicePtrFromStrings(envv)
	if err != nil {
		return preparedExec{}, err
	}
	// Let stdlib syscall.Exec restore Go's saved pre-startup soft
	// RLIMIT_NOFILE (and clear origRlimitNofile) before late limits
	// (including RLIMIT_NOFILE or RLIMIT_AS) are applied.
	_ = syscall.Exec("", nil, nil)
	return preparedExec{
		argv0p: argv0p,
		argvp:  argvp,
		envvp:  envvp,
	}, nil
}

func rawWrite(fd int, p []byte) syscall.Errno {
	var ptr uintptr
	if len(p) > 0 {
		ptr = uintptr(unsafe.Pointer(&p[0]))
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_WRITE, uintptr(fd), ptr, uintptr(len(p)))
	runtime.KeepAlive(p)
	return errno
}

func rawClose(fd int) syscall.Errno {
	_, _, errno := syscall.RawSyscall(syscall.SYS_CLOSE, uintptr(fd), 0, 0)
	return errno
}

func rawExit(code int) {
	syscall.RawSyscall(syscall.SYS_EXIT_GROUP, uintptr(code), 0, 0)
	for {
		syscall.RawSyscall(syscall.SYS_EXIT, uintptr(code), 0, 0)
	}
}

// execPrepared invokes SYS_EXECVE directly with zero Go heap allocations or
// scheduler entersyscall transitions so neither an active RLIMIT_AS nor a
// lowered cgroup pids.max can trigger runtime allocations or thread creation.
func execPrepared(p preparedExec) syscall.Errno {
	_, _, errno := syscall.RawSyscall(
		syscall.SYS_EXECVE,
		uintptr(unsafe.Pointer(p.argv0p)),
		uintptr(unsafe.Pointer(&p.argvp[0])),
		uintptr(unsafe.Pointer(&p.envvp[0])),
	)
	runtime.KeepAlive(p)
	return errno
}
