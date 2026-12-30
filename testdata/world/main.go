//go:build ignore

// Command world is the Strong-world probe the live tests exec inside a
// sandboxed tree: it reports what the process can see and touch, one
// "key=value" line per fact, so each contract clause has one line to
// assert on. Arguments: the read-only grant, the read-write grant,
// the rendezvous directory, the tree at its host path, and an
// abstract unix socket's name to connect to (each may be empty).
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	// Behavior modes for the bounds tests, selected by the first
	// argument; everything else reports facts.
	switch arg(1) {
	case "hog":
		// Announce, then touch 256 MiB: under a smaller memory bound
		// this dies after announcing — a bound that refused the process
		// its start leaves no announcement.
		fmt.Println("hog-start")
		os.Stdout.Sync()
		var chunks [][]byte
		for i := 0; i < 256; i++ {
			c := make([]byte, 1<<20)
			for j := 0; j < len(c); j += 4096 {
				c[j] = byte(j)
			}
			chunks = append(chunks, c)
		}
		fmt.Printf("hogged=%d\n", len(chunks))
		return
	case "spawn":
		// Start a long sleeper, name it, and sleep alongside it: the
		// cancellation tests check the kill reaches both.
		p, err := os.StartProcess(os.Args[0], []string{os.Args[0], "sleep"}, &os.ProcAttr{})
		if err != nil {
			fmt.Printf("spawn-err=%v\n", err)
			return
		}
		fmt.Printf("child=%d\n", p.Pid)
		os.Stdout.Sync()
		time.Sleep(5 * time.Minute)
		return
	case "fork":
		// Start four idle copies; report how many the process bound
		// refused. os.Args[0] is this binary wherever the row execed
		// it.
		refused := 0
		var procs []*os.Process
		for i := 0; i < 4; i++ {
			p, err := os.StartProcess(os.Args[0], []string{os.Args[0], "idle"}, &os.ProcAttr{})
			if err != nil {
				refused++
				continue
			}
			procs = append(procs, p)
		}
		for _, p := range procs {
			p.Wait()
		}
		fmt.Printf("fork-refused=%d\n", refused)
		return
	case "idle":
		time.Sleep(200 * time.Millisecond)
		return
	case "connect":
		// Connect a TCP socket to the address given: the witness of a
		// TCP denial applied to the process that execed this one.
		_, err := net.DialTimeout("tcp", arg(2), 2*time.Second)
		fmt.Printf("connect=%v\n", errno(err))
		return
	case "sleep":
		time.Sleep(5 * time.Minute)
		return
	case "nofile":
		var rl syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
			fmt.Printf("nofile-err=%v\n", err)
			return
		}
		fmt.Printf("nofile=%d/%d\n", rl.Cur, rl.Max)
		return
	case "statfs":
		for _, p := range os.Args[2:] {
			var sfs unix.Statfs_t
			if err := unix.Statfs(p, &sfs); err != nil {
				fmt.Printf("%s=err:%v\n", p, errno(err))
				continue
			}
			fmt.Printf("%s=rdonly:%v,nodev:%v\n", p, sfs.Flags&unix.ST_RDONLY != 0, sfs.Flags&unix.ST_NODEV != 0)
		}
		return
	case "write":
		for _, p := range os.Args[2:] {
			fmt.Printf("%s=%v\n", p, errno(os.WriteFile(p, []byte("ok"), 0o644)))
		}
		return
	case "session":
		pgid, _ := unix.Getpgid(0)
		sid, _ := unix.Getsid(0)
		fmt.Printf("pid=%d\nppid=%d\npgid=%d\nsid=%d\n", os.Getpid(), os.Getppid(), pgid, sid)
		return
	case "kill-pgrp-zero":
		_ = syscall.Kill(0, syscall.SIGKILL)
		fmt.Println("survived-kill0=true")
		return
	case "check-big":
		fmt.Printf("big-env=%d\nbig-arg=%d\n", len(os.Getenv("BIG_PAYLOAD")), len(arg(2)))
		return
	case "inspect-pid1-and-fds":
		rawFDDir, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			fmt.Printf("self-extra-fds=open-err:%v\n", err)
			return
		}
		dirFDName := fmt.Sprintf("%d", rawFDDir)
		var dbuf [2048]byte
		var fdNames []string
		for {
			n, derr := unix.ReadDirent(rawFDDir, dbuf[:])
			if errors.Is(derr, syscall.EINTR) {
				continue
			}
			if derr != nil || n <= 0 {
				break
			}
			_, _, fdNames = unix.ParseDirent(dbuf[:n], -1, fdNames)
		}
		_ = syscall.Close(rawFDDir)
		extraFDs := 0
		for _, nm := range fdNames {
			if nm == "0" || nm == "1" || nm == "2" || nm == dirFDName {
				continue
			}
			fdNum, cerr := strconv.Atoi(nm)
			if cerr != nil {
				extraFDs++
				continue
			}
			// Any descriptor leaked across execve has FD_CLOEXEC cleared
			// (the kernel closes every FD_CLOEXEC descriptor on execve),
			// whereas Go's own os.init netpoller descriptors created inside
			// this binary carry FD_CLOEXEC.
			fl, ferr := unix.FcntlInt(uintptr(fdNum), unix.F_GETFD, 0)
			if ferr != nil || fl&unix.FD_CLOEXEC == 0 {
				extraFDs++
			}
		}
		fmt.Printf("self-extra-fds=%d\n", extraFDs)

		isPermDenied := func(e error) bool {
			return errors.Is(e, syscall.EACCES) || errors.Is(e, syscall.EPERM)
		}
		pid1FDsBlocked := true
		fdEnts, errFD := os.ReadDir("/proc/1/fd")
		if errFD != nil {
			pid1FDsBlocked = isPermDenied(errFD)
		} else if len(fdEnts) == 0 {
			pid1FDsBlocked = false
		} else {
			for _, fe := range fdEnts {
				p := "/proc/1/fd/" + fe.Name()
				_, lerr := os.Readlink(p)
				fr, rerr := os.OpenFile(p, os.O_RDONLY, 0)
				if fr != nil {
					_ = fr.Close()
				}
				fw, werr := os.OpenFile(p, os.O_WRONLY, 0)
				if fw != nil {
					_ = fw.Close()
				}
				if !isPermDenied(lerr) || !isPermDenied(rerr) || !isPermDenied(werr) {
					pid1FDsBlocked = false
					break
				}
			}
		}
		_, errExeLink := os.Readlink("/proc/1/exe")
		fExe, errExeOpen := os.Open("/proc/1/exe")
		if fExe != nil {
			_ = fExe.Close()
		}
		_, errMaps := os.ReadDir("/proc/1/map_files")
		fMem, errMem := os.Open("/proc/1/mem")
		if fMem != nil {
			_ = fMem.Close()
		}
		_, errRoot := os.Readlink("/proc/1/root")
		_, errCwd := os.Readlink("/proc/1/cwd")
		blocked := pid1FDsBlocked &&
			isPermDenied(errExeLink) &&
			isPermDenied(errExeOpen) &&
			isPermDenied(errMaps) &&
			isPermDenied(errMem) &&
			isPermDenied(errRoot) &&
			isPermDenied(errCwd)
		fmt.Printf("pid1-dumpable-blocked=%v\n", blocked)
		if !blocked {
			fmt.Printf("pid1-dumpable-detail=fds:%v(dir:%v),exelink:%v,exeopen:%v,maps:%v,mem:%v,root:%v,cwd:%v\n",
				pid1FDsBlocked, errFD, errExeLink, errExeOpen, errMaps, errMem, errRoot, errCwd)
		}

		tids, err := os.ReadDir("/proc/1/task")
		if err != nil || len(tids) < 2 {
			fmt.Printf("pid1-all-threads-hardened=false task-err=%v count=%d\n", err, len(tids))
			return
		}
		allHardened := true
		for _, te := range tids {
			stBytes, rerr := os.ReadFile("/proc/1/task/" + te.Name() + "/status")
			if rerr != nil {
				allHardened = false
				break
			}
			wantFields := map[string]string{
				"CapInh:":     "0000000000000000",
				"CapPrm:":     "0000000000000000",
				"CapEff:":     "0000000000000000",
				"CapBnd:":     "0000000000000000",
				"CapAmb:":     "0000000000000000",
				"NoNewPrivs:": "1",
				"Seccomp:":    "2",
			}
			seen := 0
			for _, line := range strings.Split(string(stBytes), "\n") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					if want, ok := wantFields[parts[0]]; ok {
						if parts[1] != want {
							allHardened = false
						}
						seen++
					}
				}
			}
			if seen != len(wantFields) {
				allHardened = false
			}
		}
		fmt.Printf("pid1-all-threads-hardened=%v\n", allHardened)
		return
	case "signal-init":
		type rawSigqueueInfo struct {
			signo int32
			errno int32
			code  int32
			_     [116]byte
		}
		proc1FD, proc1Err := unix.Open("/proc/1", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if proc1Err != nil {
			fmt.Printf("signal-init-open-proc1-err=%v\n", proc1Err)
			os.Exit(2)
		}
		for _, sig := range []syscall.Signal{
			syscall.SIGTERM,
			syscall.SIGINT,
			syscall.SIGHUP,
			syscall.SIGQUIT,
			syscall.SIGABRT,
			syscall.SIGILL,
			syscall.SIGTRAP,
			syscall.SIGBUS,
			syscall.SIGFPE,
			syscall.SIGSEGV,
			syscall.SIGSTKFLT,
			syscall.SIGSYS,
			syscall.SIGUSR1,
			syscall.SIGUSR2,
			syscall.SIGPIPE,
			syscall.SIGALRM,
			syscall.SIGTSTP,
			syscall.SIGURG,
			syscall.Signal(34),
		} {
			if err := syscall.Kill(1, sig); err != nil {
				_ = syscall.Close(proc1FD)
				fmt.Printf("signal-init-kill-err=%v:%v\n", sig, err)
				os.Exit(2)
			}
			si := rawSigqueueInfo{
				signo: int32(sig),
				code:  -1, // SI_QUEUE
			}
			if _, _, e1 := syscall.Syscall(unix.SYS_RT_SIGQUEUEINFO, 1, uintptr(sig), uintptr(unsafe.Pointer(&si))); e1 != 0 {
				_ = syscall.Close(proc1FD)
				fmt.Printf("signal-init-sigqueue-err=%v:%v\n", sig, e1)
				os.Exit(2)
			}
			if _, _, e2 := syscall.Syscall6(unix.SYS_PIDFD_SEND_SIGNAL, uintptr(proc1FD), uintptr(sig), uintptr(unsafe.Pointer(&si)), 0, 0, 0); e2 != 0 && e2 != syscall.ENOSYS && e2 != syscall.EBADF && e2 != syscall.EINVAL {
				_ = syscall.Close(proc1FD)
				fmt.Printf("signal-init-pidfd-err=%v:%v\n", sig, e2)
				os.Exit(2)
			}
		}
		_ = syscall.Close(proc1FD)
		time.Sleep(50 * time.Millisecond)
		if err := syscall.Kill(1, 0); err != nil || os.Getppid() != 1 {
			fmt.Printf("init-survived=false err=%v ppid=%d\n", err, os.Getppid())
			os.Exit(3)
		}
		fmt.Println("init-survived=true")
		os.Exit(42)
	case "exact-nproc":
		budget, err := strconv.Atoi(arg(2))
		if err != nil || budget <= 0 {
			fmt.Printf("exact-nproc=bad-budget:%q\n", arg(2))
			os.Exit(2)
		}
		t0, err0 := os.ReadDir("/proc/1/task")
		time.Sleep(60 * time.Millisecond)
		t1, err1 := os.ReadDir("/proc/1/task")
		if err0 != nil || err1 != nil || len(t0) == 0 || len(t0) != len(t1) {
			fmt.Printf("init-tasks-stable=false t0=%d(%v) t1=%d(%v)\n", len(t0), err0, len(t1), err1)
			os.Exit(2)
		}
		fmt.Println("init-tasks-stable=true")
		selfEnts, serr := os.ReadDir("/proc/self/task")
		if serr != nil || len(selfEnts) == 0 || len(selfEnts) >= budget {
			fmt.Printf("exact-nproc=bad-self-tasks:%d(%v)\n", len(selfEnts), serr)
			os.Exit(2)
		}
		wantAllowed := budget - len(selfEnts)
		ts := unix.Timespec{Nsec: 250_000_000}
		var childPids []int
		allAllowedOK := true
		for i := 0; i < wantAllowed; i++ {
			r1, _, e1 := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
			if e1 != 0 {
				allAllowedOK = false
				break
			}
			if r1 == 0 {
				syscall.RawSyscall(unix.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
				syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
			}
			childPids = append(childPids, int(r1))
		}
		rExtra, _, eExtra := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		if eExtra == 0 && rExtra == 0 {
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
		if eExtra == 0 && rExtra > 0 {
			childPids = append(childPids, int(rExtra))
		}
		for _, pid := range childPids {
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &ws, 0, nil)
		}
		fmt.Printf("all-allowed-ok=%v\n", allAllowedOK)
		fmt.Printf("extra-refused-eagain=%v\n", eExtra == syscall.EAGAIN)
		return
	case "orphan-clone-middle":
		ts := unix.Timespec{Nsec: 30_000_000}
		r1, _, e1 := syscall.RawSyscall6(syscall.SYS_CLONE, 0, 0, 0, 0, 0, 0)
		if e1 != 0 {
			os.Exit(2)
		}
		if r1 == 0 {
			syscall.RawSyscall(unix.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
		fmt.Printf("clone-pid=%d\n", r1)
		os.Stdout.Sync()
		os.Exit(0)
	case "orphan-clone-nosigchld":
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			fmt.Printf("clone-nosigchld-reaped=pipe-err:%v\n", err)
			return
		}
		nullF, _ := os.OpenFile("/dev/null", os.O_RDWR, 0)
		mid, err := os.StartProcess(os.Args[0], []string{os.Args[0], "orphan-clone-middle"}, &os.ProcAttr{
			Files: []*os.File{nullF, wPipe, nullF},
		})
		_ = wPipe.Close()
		if nullF != nil {
			_ = nullF.Close()
		}
		if err != nil {
			_ = rPipe.Close()
			fmt.Printf("clone-nosigchld-reaped=start-err:%v\n", err)
			return
		}
		var buf [64]byte
		n, _ := rPipe.Read(buf[:])
		_ = rPipe.Close()
		_, _ = mid.Wait()
		line := strings.TrimSpace(string(buf[:n]))
		gpid := strings.TrimPrefix(line, "clone-pid=")
		if gpid == "" || gpid == line {
			fmt.Printf("clone-nosigchld-reaped=bad-pid:%q\n", line)
			return
		}
		reaped := false
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, serr := os.Stat("/proc/" + gpid); errors.Is(serr, os.ErrNotExist) {
				reaped = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		fmt.Printf("clone-nosigchld-reaped=%v\n", reaped)
		return
	case "orphan-middle":
		mode := arg(2)
		if mode == "" {
			mode = "sleep"
		}
		p, err := os.StartProcess(os.Args[0], []string{os.Args[0], mode}, &os.ProcAttr{
			Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		})
		if err != nil {
			os.Exit(2)
		}
		_ = p.Release()
		os.Exit(0)
	case "orphan-reap":
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			fmt.Printf("orphan-reaped=pipe-err:%v\n", err)
			return
		}
		nullF, _ := os.OpenFile("/dev/null", os.O_RDWR, 0)
		mid, err := os.StartProcess(os.Args[0], []string{os.Args[0], "orphan-middle", "sleep"}, &os.ProcAttr{
			Files: []*os.File{nullF, wPipe, nullF},
			Sys:   &syscall.SysProcAttr{Setpgid: true},
		})
		_ = wPipe.Close()
		if nullF != nil {
			_ = nullF.Close()
		}
		if err != nil {
			_ = rPipe.Close()
			fmt.Printf("orphan-reaped=start-err:%v\n", err)
			return
		}
		pgid := mid.Pid
		_, _ = mid.Wait()
		_ = rPipe.Close()
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		reaped := false
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			kerr := syscall.Kill(-pgid, 0)
			if errors.Is(kerr, syscall.ESRCH) {
				reaped = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		fmt.Printf("orphan-reaped=%v\n", reaped)
		return
	case "orphan-as-init":
		nullF, _ := os.OpenFile("/dev/null", os.O_RDWR, 0)
		mid, err := os.StartProcess(os.Args[0], []string{os.Args[0], "orphan-middle", "idle"}, &os.ProcAttr{
			Files: []*os.File{nullF, nullF, nullF},
			Sys:   &syscall.SysProcAttr{Setpgid: true},
		})
		if nullF != nil {
			_ = nullF.Close()
		}
		if err != nil {
			fmt.Printf("adopted-reaped=start-err:%v\n", err)
			return
		}
		midPid := mid.Pid
		_, _ = mid.Wait()
		var ws syscall.WaitStatus
		wpid, werr := syscall.Wait4(-1, &ws, 0, nil)
		fmt.Printf("adopted-reaped=%v\n", werr == nil && wpid > 0 && wpid != midPid)
		return
	case "stdio-close":
		gate := arg(2)
		fmt.Println("stdio-ready")
		_ = os.Stdout.Sync()
		_ = os.Stdout.Close()
		_ = os.Stderr.Close()
		_ = syscall.Close(1)
		_ = syscall.Close(2)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(gate); err == nil {
				os.Exit(0)
			}
			time.Sleep(5 * time.Millisecond)
		}
		os.Exit(3)
	}
	ro, rw, run, tree, abstract := arg(1), arg(2), arg(3), arg(4), arg(5)

	cwd, _ := os.Getwd()
	fmt.Println("cwd=" + cwd)
	fmt.Printf("pid=%d\n", os.Getpid())
	fmt.Printf("env=%d\n", len(os.Environ()))

	entries, _ := os.ReadDir("/")
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	fmt.Println("root=" + strings.Join(names, ","))

	host, _ := os.ReadFile("/proc/sys/kernel/hostname")
	fmt.Printf("proc-hostname=%q\n", strings.TrimSpace(string(host)))
	// /proc/self/comm is writable by an unprivileged capability-dropped
	// process on a read-write procfs, so EROFS proves MS_RDONLY.
	fmt.Printf("proc-write=%v\n", errno(os.WriteFile("/proc/self/comm", []byte("x"), 0o644)))
	if exe, err := os.Readlink("/proc/self/exe"); err == nil {
		fmt.Printf("proc-exe=%s\n", exe)
	} else {
		fmt.Printf("proc-exe=err:%v\n", errno(err))
	}
	if procEnts, err := os.ReadDir("/proc"); err == nil {
		var pids []string
		for _, pe := range procEnts {
			name := pe.Name()
			if len(name) > 0 && name[0] >= '0' && name[0] <= '9' {
				pids = append(pids, name)
			}
		}
		sort.Strings(pids)
		fmt.Println("proc-pids=" + strings.Join(pids, ","))
	} else {
		fmt.Printf("proc-pids=err:%v\n", errno(err))
	}
	if devEnts, err := os.ReadDir("/dev"); err == nil {
		var dnames []string
		for _, de := range devEnts {
			dnames = append(dnames, de.Name())
		}
		sort.Strings(dnames)
		fmt.Println("dev-entries=" + strings.Join(dnames, ","))
	} else {
		fmt.Printf("dev-entries=err:%v\n", errno(err))
	}
	if f, err := os.Open("/dev/urandom"); err == nil {
		var b [8]byte
		n, rerr := f.Read(b[:])
		f.Close()
		if rerr == nil && n == len(b) {
			fmt.Println("dev-urandom=ok")
		} else {
			fmt.Printf("dev-urandom=err:%v\n", errno(rerr))
		}
	} else {
		fmt.Printf("dev-urandom=%v\n", errno(err))
	}
	if f, err := os.OpenFile("/dev/null", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666); err == nil {
		_, werr := f.Write([]byte("discard"))
		f.Close()
		fmt.Printf("dev-null-write=%v\n", errno(werr))
	} else {
		fmt.Printf("dev-null-write=%v\n", errno(err))
	}
	fmt.Printf("dev-null-chmod=%v\n", errno(os.Chmod("/dev/null", 0o600)))
	fmt.Printf("dev-dir-write-err=%v\n", os.WriteFile("/dev/probe", []byte("x"), 0o644) != nil)
	if _, err := os.Open("/dev/kmsg"); err == nil {
		fmt.Println("dev-kmsg=ok")
	} else {
		fmt.Printf("dev-kmsg=%v\n", errno(err))
	}

	fmt.Printf("write-root-err=%v\n", os.WriteFile("/probe", []byte("x"), 0o644) != nil)
	fmt.Printf("mkdir-root-err=%v\n", os.Mkdir("/probe-dir", 0o755) != nil)

	// A grant is a directory holding a marker, or a file that is its
	// own marker.
	if ro != "" {
		marker, probe := ro+"/marker", ro+"/probe"
		if fi, err := os.Stat(ro); err == nil && !fi.IsDir() {
			marker, probe = ro, ro
		}
		b, err := os.ReadFile(marker)
		fmt.Printf("ro-read=%q\n", string(b))
		fmt.Printf("ro-read-err=%v\n", err != nil)
		fmt.Printf("ro-write-err=%v\n", os.WriteFile(probe, []byte("x"), 0o644) != nil)
	}
	if rw != "" {
		probe := rw + "/probe"
		if fi, err := os.Stat(rw); err == nil && !fi.IsDir() {
			probe = rw
		}
		fmt.Printf("rw-write-err=%v\n", os.WriteFile(probe, []byte("x"), 0o644) != nil)
	}
	if run != "" {
		fmt.Printf("run-write-err=%v\n", os.WriteFile(run+"/sock", []byte("x"), 0o644) != nil)
	}
	if tree != "" {
		// The tree at its host path, as a row without a mount
		// namespace presents it: readable, never written.
		b, err := os.ReadFile(tree + "/etc/tree-marker")
		fmt.Printf("tree-read=%q err=%v\n", string(b), err != nil)
		fmt.Printf("tree-write-err=%v\n", os.WriteFile(tree+"/probe", []byte("x"), 0o644) != nil)
	}
	// /proc visibility: isolated read-only PID-namespace procfs where the
	// tree is pivoted at "/", denied where an allowlist bounds the world
	// at its host paths, readable where nothing bounds it.
	_, procErr := os.ReadFile("/proc/self/stat")
	fmt.Printf("proc-read=%v\n", errno(procErr))

	// Hardening facts: the capability sets, the bounding set, the
	// no_new_privs bit, and the filter's verdict on syscalls the Strong
	// row denies.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: 0}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		fmt.Printf("caps=err:%v\n", err)
	} else {
		fmt.Printf("caps=e%x/%x,p%x/%x,i%x/%x\n", data[0].Effective, data[1].Effective, data[0].Permitted, data[1].Permitted, data[0].Inheritable, data[1].Inheritable)
	}
	bounding := 0
	for c := 0; c < 64; c++ {
		v, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err != nil {
			break
		}
		if v != 0 {
			bounding++
		}
	}
	fmt.Printf("bounding=%d\n", bounding)
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	fmt.Printf("nnp=%d err=%v\n", nnp, err != nil)
	fmt.Printf("sethostname=%v\n", errno(unix.Sethostname([]byte("x"))))
	// A user namespace is the one namespace an unprivileged process
	// may always create, and a keyring lookup needs no capability: both
	// are refused only by the filter, so they tell the filter's arm
	// apart from the capability drop's.
	fmt.Printf("unshare=%v\n", errno(unix.Unshare(unix.CLONE_NEWUSER)))
	_, keyErr := unix.KeyctlInt(unix.KEYCTL_GET_KEYRING_ID, unix.KEY_SPEC_THREAD_KEYRING, 0, 0, 0)
	fmt.Printf("keyctl=%v\n", errno(keyErr))
	fmt.Printf("mount=%v\n", errno(unix.Mount("none", "/", "", unix.MS_REMOUNT|unix.MS_BIND, "")))
	fmt.Printf("ptrace=%v\n", errno(unix.PtraceAttach(1)))
	// Witnesses no capability governs: only the filter refuses these.
	_, _, uringErr := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0)
	fmt.Printf("io_uring_setup=%v\n", errno(uringErr))
	_, _, perfErr := unix.Syscall6(unix.SYS_PERF_EVENT_OPEN, 0, 0, ^uintptr(0), ^uintptr(0), 0, 0)
	fmt.Printf("perf_event_open=%v\n", errno(perfErr))
	buf := make([]byte, 1)
	local := []unix.Iovec{{Base: &buf[0], Len: 1}}
	remote := []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&buf[0])), Len: 1}}
	_, vmErr := unix.ProcessVMReadv(os.Getpid(), local, remote, 0)
	fmt.Printf("process_vm_readv=%v\n", errno(vmErr))
	_, _, keyReqErr := unix.Syscall6(unix.SYS_REQUEST_KEY, 0, 0, 0, 0, 0, 0)
	fmt.Printf("request_key=%v\n", errno(keyReqErr))
	var tx unix.Timex
	_, adjErr := unix.ClockAdjtime(unix.CLOCK_REALTIME, &tx)
	fmt.Printf("clock_adjtime=%v\n", errno(adjErr))
	_, dialErr := net.DialTimeout("tcp", "1.1.1.1:443", 2*time.Second)
	fmt.Printf("dial-err=%v\n", dialErr != nil)
	// IPC with the host: a signal to the parent — the caller, on a
	// row without a pid namespace — and a connection to an abstract
	// unix socket the caller listens on; a row scoping IPC refuses
	// both with EPERM.
	if ppid := os.Getppid(); ppid != 0 {
		fmt.Printf("signal-parent=%v\n", errno(unix.Kill(ppid, 0)))
	}
	if abstract != "" {
		c, err := net.DialTimeout("unix", "@"+abstract, 2*time.Second)
		if err == nil {
			c.Close()
		}
		fmt.Printf("abstract-connect=%v\n", errno(err))
	}
	// The socket itself, by family: a row denying the network at the
	// socket refuses every family but the local one.
	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); err == nil {
		unix.Close(fd)
		fmt.Println("socket-inet=ok")
	} else {
		fmt.Printf("socket-inet=%v\n", errno(err))
	}
	if fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); err == nil {
		unix.Close(fd)
		fmt.Println("socket-unix=ok")
	} else {
		fmt.Printf("socket-unix=%v\n", errno(err))
	}

	ifaces, _ := net.Interfaces()
	var ifnames []string
	for _, i := range ifaces {
		ifnames = append(ifnames, i.Name)
	}
	sort.Strings(ifnames)
	fmt.Println("ifaces=" + strings.Join(ifnames, ","))
}

// errno names a syscall's failure the way the row's filter produces
// it, so a test can tell EPERM from any other refusal.
func errno(err error) string {
	if err == nil {
		return "ok"
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		if e == 0 {
			return "ok"
		}
		return e.Error()
	}
	return err.Error()
}

func arg(i int) string {
	if len(os.Args) > i {
		return os.Args[i]
	}
	return ""
}
