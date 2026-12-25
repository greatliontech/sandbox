//go:build linux || darwin

package sandbox

import (
	"errors"
	"math"
	"os"
	"syscall"
	"testing"
)

// TestClassifyStatus pins the status pipe's reading on every platform
// that re-execs: each shape the protocol writes, and the shapes it
// never does.
func TestClassifyStatus(t *testing.T) {
	for _, c := range []struct {
		in     string
		want   initOutcome
		reason string
		errno  syscall.Errno
	}{
		{"", initDied, "", 0},
		{statusExecing, initExeced, "", 0},
		{statusFailed + "why", initRefused, "why", 0},
		{statusApplyFailed + "how", initApplyFailed, "how", 0},
		{statusExecing + statusFailed + "exec x: y", initRefused, "exec x: y", 0},
		{formatStatusFailure(statusExecing+statusFailed, "exec x: text file busy", syscall.ETXTBSY), initRefused, "exec x: text file busy", syscall.ETXTBSY},
		{statusApplying, initApplierDied, "", 0},
		{statusApplying + statusFailed + "exec /usr/bin/sandbox-exec: argument list too long", initRefused, "exec /usr/bin/sandbox-exec: argument list too long", 0},
		{statusApplying + formatStatusFailure(statusFailed, "exec /usr/bin/sandbox-exec: argument list too long", syscall.E2BIG), initRefused, "exec /usr/bin/sandbox-exec: argument list too long", syscall.E2BIG},
		{statusApplying + statusApplyFailed + "exec /usr/bin/sandbox-exec: no such file", initApplyFailed, "exec /usr/bin/sandbox-exec: no such file", 0},
		{statusApplying + formatStatusFailure(statusApplyFailed, "exec /usr/bin/sandbox-exec: no such file", syscall.ENOENT), initApplyFailed, "exec /usr/bin/sandbox-exec: no such file", syscall.ENOENT},
		{statusApplying + statusStaged, initStageDied, "", 0},
		{statusApplying + statusStaged + statusFailed + "bound: EINVAL", initRefused, "bound: EINVAL", 0},
		{statusApplying + statusStaged + statusExecing, initExeced, "", 0},
		{statusApplying + statusStaged + statusExecing + statusFailed + "exec x: y", initRefused, "exec x: y", 0},
		{statusApplying + statusStaged + formatStatusFailure(statusExecing+statusFailed, "exec x: text file busy", syscall.ETXTBSY), initRefused, "exec x: text file busy", syscall.ETXTBSY},
		{statusApplying + statusStaged + statusApplyFailed + "decode", initApplyFailed, "decode", 0},
		{formatStatusFailure(statusFailed, "chdir /a:b:c: no such file", syscall.ENOENT), initRefused, "chdir /a:b:c: no such file", syscall.ENOENT},
		{formatStatusFailure(statusFailed, "why", syscall.Errno(0)), initRefused, "why", 0},
		{formatStatusFailure(statusFailed, "perm", syscall.Errno(1)), initRefused, "perm", syscall.Errno(1)},
		{formatStatusFailure(statusFailed, "badf", syscall.Errno(9)), initRefused, "badf", syscall.Errno(9)},
		{formatStatusFailure(statusFailed, "child", syscall.Errno(10)), initRefused, "child", syscall.Errno(10)},
		{formatStatusFailure(statusFailed, "msgsize", syscall.Errno(90)), initRefused, "msgsize", syscall.Errno(90)},
		{formatStatusFailure(statusFailed, "max32", syscall.Errno(math.MaxUint32)), initRefused, "max32", syscall.Errno(math.MaxUint32)},
		{statusFailed + statusErrno + "4294967295:why", initRefused, "why", syscall.Errno(math.MaxUint32)},
		{statusFailed + statusErrno + "4294967296:why", initGarbled, "", 0},
		{statusFailed + statusErrno + ":why", initGarbled, "", 0},
		{statusFailed + statusErrno + "1a:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "1_0:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "+1:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "-1:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "/1:why", initGarbled, "", 0},
		{statusFailed + statusErrno + ";:why", initGarbled, "", 0},
		{statusFailed + statusErrno + " 1:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "1 :why", initGarbled, "", 0},
		{statusFailed + statusErrno + "0:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "01:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "abc:why", initGarbled, "", 0},
		{statusFailed + statusErrno + "26", initGarbled, "", 0},
		{statusApplying + statusExecing, initGarbled, "", 0},
		{statusApplying + "junk", initGarbled, "", 0},
		{"junk", initGarbled, "", 0},
	} {
		got, reason, errno := classifyStatus([]byte(c.in))
		if got != c.want || reason != c.reason || errno != c.errno {
			t.Errorf("classifyStatus(%q) = %v %q %v, want %v %q %v", c.in, got, reason, errno, c.want, c.reason, c.errno)
		}
	}

	wantMaxPtr := syscall.Errno(0)
	if uint64(^uintptr(0)) <= math.MaxUint32 {
		wantMaxPtr = syscall.Errno(^uintptr(0))
	}
	if got, reason, errno := classifyStatus([]byte(formatStatusFailure(statusFailed, "maxptr", syscall.Errno(^uintptr(0))))); got != initRefused || reason != "maxptr" || errno != wantMaxPtr {
		t.Errorf("formatStatusFailure(^uintptr(0)) round-trip = %v %q %v, want %v %q %v", got, reason, errno, initRefused, "maxptr", wantMaxPtr)
	}
	if uint64(^uintptr(0)) > math.MaxUint32 {
		over := uint64(math.MaxUint32) + 1
		if got, reason, errno := classifyStatus([]byte(formatStatusFailure(statusFailed, "over32", syscall.Errno(uintptr(over))))); got != initRefused || reason != "over32" || errno != 0 {
			t.Errorf("formatStatusFailure(MaxUint32+1) round-trip = %v %q %v, want %v %q 0", got, reason, errno, initRefused, "over32")
		}
	}
}

// TestInitUnread pins the reading of a config write's failure: for
// want of a reader with nothing reported, the init's death; with
// anything reported, or for any other failure, the write's own.
func TestInitUnread(t *testing.T) {
	epipe := &os.PathError{Op: "write", Path: "|1", Err: syscall.EPIPE}
	for _, c := range []struct {
		err    error
		status string
		want   bool
	}{
		{epipe, "", true},
		{epipe, statusFailed + "why", false},
		{epipe, statusExecing, false},
		{&os.PathError{Op: "write", Path: "|1", Err: syscall.EBADF}, "", false},
		{errors.New("encode"), "", false},
	} {
		if got := initUnread(c.err, []byte(c.status)); got != c.want {
			t.Errorf("initUnread(%v, %q) = %v, want %v", c.err, c.status, got, c.want)
		}
	}
}
