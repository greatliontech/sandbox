//go:build darwin

package sandbox

import (
	"errors"
	"syscall"
)

type preparedExec struct {
	cmd  string
	argv []string
	envv []string
}

func prepareExec(cmd string, argv, envv []string) (preparedExec, error) {
	if _, err := syscall.BytePtrFromString(cmd); err != nil {
		return preparedExec{}, err
	}
	if _, err := syscall.SlicePtrFromStrings(argv); err != nil {
		return preparedExec{}, err
	}
	if _, err := syscall.SlicePtrFromStrings(envv); err != nil {
		return preparedExec{}, err
	}
	return preparedExec{cmd: cmd, argv: argv, envv: envv}, nil
}

func rawWrite(fd int, p []byte) syscall.Errno {
	_, err := syscall.Write(fd, p)
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return 0
}

func rawClose(fd int) syscall.Errno {
	err := syscall.Close(fd)
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return 0
}

func rawExit(code int) {
	syscall.Exit(code)
}

func execPrepared(p preparedExec) syscall.Errno {
	err := syscall.Exec(p.cmd, p.argv, p.envv)
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return syscall.EINVAL
}
