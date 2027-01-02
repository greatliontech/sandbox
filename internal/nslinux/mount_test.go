//go:build linux

package nslinux

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/greatliontech/sandbox/internal/testdemand"
	"golang.org/x/sys/unix"
)

func TestLockedFlagsMapsEachLockableAttribute(t *testing.T) {
	cases := []struct {
		name   string
		statfs int64
		want   uintptr
	}{
		{"none", 0, 0},
		{"nosuid", unix.ST_NOSUID, unix.MS_NOSUID},
		{"nodev", unix.ST_NODEV, unix.MS_NODEV},
		{"noexec", unix.ST_NOEXEC, unix.MS_NOEXEC},
		{"noatime", unix.ST_NOATIME, unix.MS_NOATIME},
		{"nodiratime", unix.ST_NODIRATIME, unix.MS_NODIRATIME},
		{"relatime", unix.ST_RELATIME, unix.MS_RELATIME},
		{"nosymfollow", stNosymfollow, unix.MS_NOSYMFOLLOW},
		{
			"all combined",
			unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC | unix.ST_NOATIME | unix.ST_NODIRATIME | unix.ST_RELATIME | stNosymfollow,
			unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_NOATIME | unix.MS_NODIRATIME | unix.MS_RELATIME | unix.MS_NOSYMFOLLOW,
		},
		// Read-only is not a locked *attribute* — the remount sets
		// MS_RDONLY itself — and statfs exposes no strictatime bit,
		// so neither may leak into the repeated set.
		{"rdonly ignored", unix.ST_RDONLY, 0},
		{"rdonly plus nosuid", unix.ST_RDONLY | unix.ST_NOSUID, unix.MS_NOSUID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lockedFlags(tc.statfs); got != tc.want {
				t.Errorf("lockedFlags(%#x) = %#x, want %#x", tc.statfs, got, tc.want)
			}
		})
	}
}

func TestLockedMountFlagsFailsLoudOnStatfsError(t *testing.T) {
	// A path that cannot be statfs'd cannot have its locked flags
	// repeated; proceeding would trade the real diagnostic for a
	// confusing kernel EPERM, so the verb refuses instead.
	if _, err := lockedMountFlags("/nonexistent/nslinux-test"); !errors.Is(err, unix.ENOENT) {
		t.Errorf("lockedMountFlags(/nonexistent/nslinux-test) = %v, want ENOENT", err)
	}
}

// idsByPoint tells the mount a path reaches from a table alone: the
// listed mount whose point is the longest prefix of the path, the
// last listed on a tie — the shape of a tree with no moves and no
// mounts over mounts — and refuses the paths named unreadable.
func idsByPoint(recs []Mount, unreadable ...string) func(string) (int, error) {
	return func(p string) (int, error) {
		if slices.Contains(unreadable, p) {
			return 0, &os.PathError{Op: "statx", Path: p, Err: unix.EACCES}
		}
		best := -1
		for i, r := range recs {
			if (r.Point == p || beneathPath(p, r.Point)) && (best < 0 || len(r.Point) >= len(recs[best].Point)) {
				best = i
			}
		}
		if best < 0 {
			return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOENT}
		}
		return recs[best].ID, nil
	}
}

// hostReadOnlyMounts lists "/" and its reachable non-substrate
// descendants by parent id, shallowest first, decoding mountinfo's
// octal escapes; mounts covered by a later bind at the same path are
// left out, and readOnlyTargets must name active mount points.
func TestHostReadOnlyMountsSubtreeOrderAndEscapes(t *testing.T) {
	info := []byte(strings.Join([]string{
		"10 1 8:1 / / rw - ext4 /dev/sda1 rw",
		"22 10 0:21 / /proc rw - proc proc rw",
		"40 10 0:30 / /mnt rw - tmpfs tmpfs rw",
		"41 40 0:31 / /mnt/old rw - tmpfs tmpfs rw",
		"43 10 0:33 / /other rw - tmpfs tmpfs rw",
		"50 40 0:30 / /mnt rw - tmpfs tmpfs rw",
		"51 50 0:32 / /mnt/pts rw - tmpfs tmpfs rw",
		"52 50 0:34 / /mnt/with\\040space rw - tmpfs tmpfs rw",
		"53 52 0:35 / /mnt/with\\040space/deep rw - tmpfs tmpfs rw",
		"54 50 0:36 /root\r\u00a0\u202fdir /mnt/cr\rmp\u00a0nbsp\u202fnnbsp rw - tmpfs tmpfs rw",
	}, "\n"))
	recs := ParseMountinfo(info)
	if recs[1].Type != "proc" || recs[7].Type != "tmpfs" {
		t.Fatalf("types = %q, %q; want proc and tmpfs", recs[1].Type, recs[7].Type)
	}
	ids := func(p string) (int, error) {
		// Mount 50 stacked over 40 hides 40's child /mnt/old (41).
		if p == "/mnt/old" {
			return 50, nil
		}
		return idsByPoint(recs)(p)
	}
	uid := func(string) (uint32, error) { return 65534, nil }
	got, err := hostReadOnlyMounts(info, nil, []string{"/mnt/"}, ids, uid, 0)
	if err != nil {
		t.Fatalf("hostReadOnlyMounts: %v", err)
	}
	want := []string{"/", "/other", "/mnt", "/mnt/pts", "/mnt/with space", "/mnt/cr\rmp\u00a0nbsp\u202fnnbsp", "/mnt/with space/deep"}
	if !slices.Equal(got, want) {
		t.Fatalf("hostReadOnlyMounts = %q, want %q", got, want)
	}
	if _, err := hostReadOnlyMounts(info, nil, []string{"/nowhere"}, ids, uid, 0); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("hostReadOnlyMounts(/nowhere) = %v, want unlisted refusal", err)
	}
}

func TestParseMountinfoPreservesNonSpaceTabWhitespaceAndEscapedType(t *testing.T) {
	info := []byte(strings.Join([]string{
		"10 1 8:1 / / rw - ext4 /dev/sda1 rw",
		"11 10 8:1 /src\rcr /mnt/with\rcr rw,relatime shared:1 - fuse.my\\040fs\\011type src rw",
		"12 10 8:1 /src\u00a0nbsp /mnt/with\u00a0nbsp rw - tmpfs tmpfs rw",
		"13 10 8:1 /src\u202fnnbsp /mnt/with\u202fnnbsp\vvt\fff rw - tmpfs tmpfs rw",
	}, "\n"))
	got := ParseMountinfo(info)
	want := []Mount{
		{ID: 10, Parent: 1, Dev: "8:1", Root: "/", Point: "/", Type: "ext4"},
		{ID: 11, Parent: 10, Dev: "8:1", Root: "/src\rcr", Point: "/mnt/with\rcr", Type: "fuse.my fs\ttype"},
		{ID: 12, Parent: 10, Dev: "8:1", Root: "/src\u00a0nbsp", Point: "/mnt/with\u00a0nbsp", Type: "tmpfs"},
		{ID: 13, Parent: 10, Dev: "8:1", Root: "/src\u202fnnbsp", Point: "/mnt/with\u202fnnbsp\vvt\fff", Type: "tmpfs"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseMountinfo = %#v, want %#v", got, want)
	}
}

// The mount a path reaches is the kernel's word, not the listing's
// order: a mount moved under a later-listed mount is reached through
// it, a mount mounted over is reached by no path, and a mount point
// that cannot be read is listed apart as one that may reach its
// mount.
func TestMountsByKernelWord(t *testing.T) {
	recs := []Mount{
		{ID: 1, Parent: 0, Dev: "8:1", Root: "/", Point: "/"},
		{ID: 584, Parent: 585, Dev: "8:1", Root: "/home/u/parent", Point: "/x/a/b"}, // moved under 585 after 585 was mounted
		{ID: 585, Parent: 1, Dev: "0:50", Root: "/", Point: "/x/a"},
		{ID: 590, Parent: 1, Dev: "0:51", Root: "/", Point: "/x/c"}, // covered by 591
		{ID: 591, Parent: 1, Dev: "0:52", Root: "/", Point: "/x/c"},
		{ID: 592, Parent: 1, Dev: "0:53", Root: "/", Point: "/x/locked/m"},
		{ID: 593, Parent: 1, Dev: "0:54", Root: "/", Point: "/x/auto"}, // an automount point, mounted over since the listing
	}
	ids := map[string]int{"/x/a/b/tree": 584, "/x/a/b": 584, "/x/a": 585, "/x/c": 591, "/x/c/f": 591, "/": 1, "/x": 1, "/x/auto": 999}
	m := NewMounts(recs, func(p string) (int, error) {
		if id, ok := ids[p]; ok {
			return id, nil
		}
		return 0, &os.PathError{Op: "statx", Path: p, Err: unix.EACCES}
	})
	if at, err := m.At("/x/a/b/tree"); err != nil || at == nil || at.ID != 584 {
		t.Errorf("At(/x/a/b/tree) = %+v, %v; want the moved mount", at, err)
	}
	if at, err := m.At("/x/c/f"); err != nil || at == nil || at.ID != 591 {
		t.Errorf("At(/x/c/f) = %+v, %v; want the mount over", at, err)
	}
	if _, err := m.At("/x/locked/m"); !errors.Is(err, unix.EACCES) {
		t.Errorf("At(/x/locked/m) = %v, want EACCES", err)
	}
	visible, unread := m.Beneath("/x")
	var ids2 []int
	for _, r := range visible {
		ids2 = append(ids2, r.ID)
	}
	if !slices.Equal(ids2, []int{584, 585, 591}) {
		t.Errorf("Beneath(/x) = %v, want [584 585 591]", ids2)
	}
	if len(unread) != 2 || unread[0].ID != 592 || unread[1].ID != 593 {
		t.Errorf("Beneath(/x) unread = %v, want the unreadable point's mount and the one the kernel names unlisted", unread)
	}
	if _, err := m.At("/x/auto"); !errors.Is(err, ErrUnlisted) {
		t.Errorf("At of a point reaching an unlisted mount: %v, want ErrUnlisted", err)
	}
	// A spelling through a mount is covered by a mount hanging beneath
	// it, by parent ids: the moved mount under 585 covers /x/a/b and
	// what lies beneath, not /x/a/c; a mount beside it covers nothing.
	o := recs[2]
	for p, want := range map[string]bool{"/x/a/b": true, "/x/a/b/tree": true, "/x/a": false, "/x/a/c": false} {
		if got := m.Covers(o, p); got != want {
			t.Errorf("Covers(585, %s) = %v, want %v", p, got, want)
		}
	}
	if m.Covers(recs[0], "/x/c/f") != true {
		t.Error("Covers(1, /x/c/f): the mounts at /x/c hang under 1, want covered")
	}
	// A presenting mount covered itself: a mount stacked on its point
	// from it, or hung over an ancestor of its point from a mount
	// above it, which no path through it survives; its own ancestors
	// cover nothing.
	stacked := NewMounts([]Mount{
		{ID: 1, Parent: 0, Dev: "8:1", Root: "/", Point: "/"},
		{ID: 2, Parent: 1, Dev: "8:1", Root: "/data", Point: "/srv/view"},
		{ID: 3, Parent: 2, Dev: "0:80", Root: "/", Point: "/srv/view"},
		{ID: 4, Parent: 1, Dev: "8:1", Root: "/data", Point: "/mnt/view"},
		{ID: 5, Parent: 1, Dev: "0:81", Root: "/", Point: "/mnt"},
	}, func(string) (int, error) { return 0, os.ErrNotExist })
	for _, c := range []struct {
		o    int
		p    string
		want bool
	}{{2, "/srv/view/x", true}, {2, "/srv/view", true}, {4, "/mnt/view/x", true}, {1, "/etc/x", false}, {1, "/srv/view/x", true}} {
		if got := stacked.Covers(stacked.recs[stacked.index[c.o]], c.p); got != c.want {
			t.Errorf("Covers(%d, %s) = %v, want %v", c.o, c.p, got, c.want)
		}
	}
	// A mount hidden beside the chain covers nothing: c at x/y hangs
	// from the root, inside the region of the bind at x attached
	// after it, which hides it; o at x/y/z hangs from that bind.
	hidden := NewMounts([]Mount{
		{ID: 1, Parent: 0, Dev: "8:1", Root: "/", Point: "/"},
		{ID: 584, Parent: 1, Dev: "0:90", Root: "/", Point: "/cv/x/y"},
		{ID: 585, Parent: 1, Dev: "8:1", Root: "/cv/S", Point: "/cv/x"},
		{ID: 586, Parent: 585, Dev: "0:91", Root: "/", Point: "/cv/x/y/z"},
	}, func(string) (int, error) { return 0, os.ErrNotExist })
	if hidden.Covers(hidden.recs[3], "/cv/x/y/z/parent/tree") {
		t.Error("Covers(o at /cv/x/y/z): the hidden sibling at /cv/x/y counted as covering")
	}
}

func TestHostReadOnlyMountsCyclicParentTerminates(t *testing.T) {
	// Self-parented root and mutual parent cycles must terminate without looping.
	uid := func(string) (uint32, error) { return 65534, nil }
	for _, tc := range []struct {
		name string
		info string
		want []string
	}{
		{
			name: "self-parented root",
			info: "10 10 0:1 / / rw - tmpfs tmpfs rw\n11 10 0:2 / /sub rw - tmpfs tmpfs rw\n",
			want: []string{"/", "/sub"},
		},
		{
			name: "two-node cycle",
			info: "1 2 0:1 / / rw - tmpfs tmpfs rw\n2 1 0:1 / /sub rw - tmpfs tmpfs rw\n",
			want: []string{"/", "/sub"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := ParseMountinfo([]byte(tc.info))
			got, err := hostReadOnlyMounts([]byte(tc.info), nil, []string{"/sub"}, idsByPoint(recs), uid, 0)
			if err != nil {
				t.Fatalf("hostReadOnlyMounts unexpected err: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("hostReadOnlyMounts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHostReadOnlyMounts(t *testing.T) {
	baseInfo := strings.Join([]string{
		"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
		"40 41 0:9 / /dev rw - devtmpfs devtmpfs rw",
		"42 40 0:27 / /dev/shm rw - tmpfs tmpfs rw",
		"52 41 0:25 / /proc rw - proc proc rw",
		"2 52 0:3 / /proc/sys/fs/binfmt_misc rw - autofs systemd-1 rw",
		"46 41 0:26 / /sys rw - sysfs sysfs rw",
		"48 46 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw",
		"53 41 0:29 / /run rw - tmpfs tmpfs rw",
		"55 53 0:52 / /run/credentials/secret rw - tmpfs none ro",
		"56 53 0:53 / /run/user/1000 rw - tmpfs tmpfs rw",
		"60 41 0:60 / /efi rw - autofs systemd-1 rw",
		"61 41 0:61 / /boot rw - autofs systemd-1 rw",
		"62 61 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw",
		"64 41 0:56 / /tmp rw - tmpfs tmpfs rw",
		"65 64 0:57 / /tmp/rw/sub rw - tmpfs tmpfs rw",
		"66 64 0:58 / /tmp/ro rw - tmpfs tmpfs rw",
		"67 66 0:59 / /tmp/ro/sub rw - tmpfs tmpfs rw",
		"68 66 0:62 / /tmp/ro/barred/mnt rw - tmpfs tmpfs rw",
		"70 64 0:56 /rw /tmp/rw rw - tmpfs tmpfs rw",
		"71 70 0:57 / /tmp/rw/sub rw - tmpfs tmpfs rw",
		"80 41 0:80 / /vanished rw - tmpfs tmpfs rw",
	}, "\n")

	activeIDs := map[string]int{
		"/":              41,
		"/dev":           40,
		"/dev/shm":       42,
		"/proc":          52,
		"/sys":           46,
		"/sys/fs/cgroup": 48,
		"/run":           53,
		"/run/user/1000": 56,
		"/efi":           60,
		"/boot":          62, // vfat 62 covers autofs 61
		"/tmp":           64,
		"/tmp/ro":        66,
		"/tmp/ro/sub":    67,
		"/tmp/rw":        70,
		"/tmp/rw/sub":    71, // cloned submount 71 covers pre-bind 65
	}

	cases := []struct {
		name      string
		info      string
		writable  []string
		readOnly  []string
		mountID   func(string) (int, error)
		statUID   func(string) (uint32, error)
		euid      int
		want      []string
		wantError string
	}{
		{
			name:     "keeps writable subtree, verifies readOnly target and submounts, skips proc/dev/autofs/covered/vanished/other-user EACCES",
			info:     baseInfo,
			writable: []string{"/tmp/rw"},
			readOnly: []string{"/tmp/ro"},
			mountID: func(p string) (int, error) {
				if p == "/vanished" {
					return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOENT}
				}
				if p == "/run/credentials/secret" || p == "/tmp/ro/barred/mnt" {
					return 0, &os.PathError{Op: "statx", Path: p, Err: unix.EACCES}
				}
				if id, ok := activeIDs[p]; ok {
					return id, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOENT}
			},
			statUID: func(p string) (uint32, error) {
				if p == "/run/credentials/secret" || p == "/tmp/ro/barred/mnt" {
					return 0, &os.PathError{Op: "stat", Path: p, Err: unix.EACCES}
				}
				// Host root directories appear as overflowuid (65534) inside the userns (euid 0).
				return 65534, nil
			},
			euid: 0,
			want: []string{"/", "/sys", "/run", "/tmp", "/sys/fs/cgroup", "/run/user/1000", "/boot", "/tmp/ro", "/tmp/ro/sub"},
		},
		{
			name: "caller-owned EACCES fails closed",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"90 41 0:90 / /tmp/owned-closed/sub rw - tmpfs tmpfs rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.EACCES}
			},
			statUID: func(p string) (uint32, error) {
				switch p {
				case "/", "/tmp":
					return 65534, nil
				case "/tmp/owned-closed":
					return 0, nil // owned by caller (euid 0 in userns)
				default:
					return 0, &os.PathError{Op: "lstat", Path: p, Err: unix.EACCES}
				}
			},
			euid:      0,
			wantError: "/tmp/owned-closed/sub",
		},
		{
			name: "ENOTDIR mountpoint skipped",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"91 41 0:91 / /tmp/notdir/sub rw - tmpfs tmpfs rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOTDIR}
			},
			statUID: func(string) (uint32, error) { return 0, nil },
			euid:    0,
			want:    []string{"/"},
		},
		{
			name: "ELOOP mountpoint skipped",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"93 41 0:93 / /tmp/loop/sub rw - tmpfs tmpfs rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ELOOP}
			},
			statUID: func(string) (uint32, error) { return 0, nil },
			euid:    0,
			want:    []string{"/"},
		},
		{
			name: "ENAMETOOLONG mountpoint skipped",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"94 41 0:94 / /tmp/long/sub rw - tmpfs tmpfs rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENAMETOOLONG}
			},
			statUID: func(string) (uint32, error) { return 0, nil },
			euid:    0,
			want:    []string{"/"},
		},
		{
			name: "ENAMETOOLONG during permission walk skipped",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"98 41 0:98 / /tmp/long-walk/sub rw - tmpfs tmpfs rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.EACCES}
			},
			statUID: func(p string) (uint32, error) {
				switch p {
				case "/", "/tmp":
					return 0, nil
				default:
					return 0, &os.PathError{Op: "stat", Path: p, Err: unix.ENAMETOOLONG}
				}
			},
			euid: 0,
			want: []string{"/"},
		},
		{
			name:      "unlisted writable bind fails closed",
			info:      "41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw\n",
			writable:  []string{"/tmp/unlisted"},
			mountID:   func(string) (int, error) { return 41, nil },
			statUID:   func(string) (uint32, error) { return 65534, nil },
			euid:      0,
			wantError: "writable bind /tmp/unlisted is not listed at that path",
		},
		{
			name:      "unlisted or symlinked read-only bind fails closed",
			info:      "41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw\n66 41 0:58 / /tmp/ro rw - tmpfs tmpfs rw\n",
			readOnly:  []string{"/tmp/link-to-ro"},
			mountID:   func(p string) (int, error) { return 41, nil },
			statUID:   func(string) (uint32, error) { return 65534, nil },
			euid:      0,
			wantError: "read-only /tmp/link-to-ro: the bind is not listed at that path (active mount /)",
		},
		{
			name:     "read-only bind lookup error fails closed",
			info:     "41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw\n",
			readOnly: []string{"/tmp/missing-ro"},
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOENT}
			},
			statUID:   func(string) (uint32, error) { return 65534, nil },
			euid:      0,
			wantError: "read-only /tmp/missing-ro:",
		},
		{
			name: "read-only bind overlapping writable subtree fails closed",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"70 41 0:56 / /tmp/rw rw - tmpfs tmpfs rw",
				"71 70 0:57 / /tmp/rw/sub rw - tmpfs tmpfs rw",
			}, "\n"),
			writable: []string{"/tmp/rw"},
			readOnly: []string{"/tmp/rw/sub"},
			mountID: func(p string) (int, error) {
				switch p {
				case "/":
					return 41, nil
				case "/tmp/rw":
					return 70, nil
				case "/tmp/rw/sub":
					return 71, nil
				default:
					return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOENT}
				}
			},
			statUID:   func(string) (uint32, error) { return 65534, nil },
			euid:      0,
			wantError: "read-only /tmp/rw/sub: overlaps writable bind",
		},
		{
			name: "unexpected mount lookup error fails closed",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"92 41 0:92 / /mnt/ioerr rw - tmpfs tmpfs rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				if p == "/" {
					return 41, nil
				}
				return 0, &os.PathError{Op: "statx", Path: p, Err: unix.EIO}
			},
			statUID:   func(string) (uint32, error) { return 65534, nil },
			euid:      0,
			wantError: "/mnt/ioerr",
		},
		{
			name: "CR, NBSP, and NNBSP in Root and Point are included intact",
			info: strings.Join([]string{
				"41 1 0:35 / / rw - btrfs /dev/nvme0n1p3 rw",
				"95 41 0:95 /root\rcr /mnt/cr\rdir rw - tmpfs tmpfs rw",
				"96 41 0:96 /root\u00a0nbsp /mnt/nbsp\u00a0dir rw - tmpfs tmpfs rw",
				"97 96 0:97 /root\u202fnnbsp /mnt/nbsp\u00a0dir/nnbsp\u202fsub rw - fuse.sub\\040fs src rw",
			}, "\n"),
			mountID: func(p string) (int, error) {
				switch p {
				case "/":
					return 41, nil
				case "/mnt/cr\rdir":
					return 95, nil
				case "/mnt/nbsp\u00a0dir":
					return 96, nil
				case "/mnt/nbsp\u00a0dir/nnbsp\u202fsub":
					return 97, nil
				default:
					return 0, &os.PathError{Op: "statx", Path: p, Err: unix.ENOENT}
				}
			},
			statUID: func(string) (uint32, error) { return 65534, nil },
			euid:    0,
			want: []string{
				"/",
				"/mnt/cr\rdir",
				"/mnt/nbsp\u00a0dir",
				"/mnt/nbsp\u00a0dir/nnbsp\u202fsub",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hostReadOnlyMounts([]byte(tc.info), tc.writable, tc.readOnly, tc.mountID, tc.statUID, tc.euid)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("hostReadOnlyMounts err = %v, want error containing %q (got=%v)", err, tc.wantError, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("hostReadOnlyMounts unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("hostReadOnlyMounts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStatUIDFollowsSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	validLink := filepath.Join(dir, "valid-link")
	if err := os.Symlink(target, validLink); err != nil {
		t.Fatal(err)
	}
	uid, err := statUID(validLink)
	if err != nil || int(uid) != os.Geteuid() {
		t.Fatalf("statUID(validLink) = %d, %v; want %d, nil", uid, err, os.Geteuid())
	}
	danglingLink := filepath.Join(dir, "dangling-link")
	if err := os.Symlink(filepath.Join(dir, "missing"), danglingLink); err != nil {
		t.Fatal(err)
	}
	if _, err := statUID(danglingLink); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("statUID(danglingLink) = %v, want ENOENT (confirming unix.Stat rather than unix.Lstat)", err)
	}
}

func TestStageRootValidationAndDiskRefusals(t *testing.T) {
	if _, err := buildStageTrie([]StageTarget{
		{Rel: "src", Dir: true},
		{Rel: "mnt/sub/work", Dir: true},
		{Rel: "etc/app.conf", Dir: false},
		{Rel: "max/" + strings.Repeat("a", 255), Dir: true},
	}); err != nil {
		t.Fatalf("buildStageTrie(valid): %v", err)
	}

	for _, tc := range []struct {
		name      string
		targets   []StageTarget
		wantErr   string
		wantErrno syscall.Errno
	}{
		{"empty rel", []StageTarget{{Rel: ""}}, "invalid target", 0},
		{"leading slash", []StageTarget{{Rel: "/src"}}, "invalid target", 0},
		{"nul byte", []StageTarget{{Rel: "src\x00bad"}}, "invalid target", 0},
		{"trailing slash", []StageTarget{{Rel: "src/"}}, "unclean target", 0},
		{"double slash", []StageTarget{{Rel: "src//sub"}}, "unclean target", 0},
		{"dot", []StageTarget{{Rel: "."}}, "unclean target", 0},
		{"nested dot", []StageTarget{{Rel: "src/."}}, "unclean target", 0},
		{"dotdot", []StageTarget{{Rel: ".."}}, "unclean target", 0},
		{"nested dotdot", []StageTarget{{Rel: "src/.."}}, "unclean target", 0},
		{"segment over 255", []StageTarget{{Rel: "mnt/" + strings.Repeat("a", 256)}}, "", unix.ENAMETOOLONG},
		{"proc root", []StageTarget{{Rel: "proc"}}, "overlaps substrate /proc", 0},
		{"proc child", []StageTarget{{Rel: "proc/self"}}, "overlaps substrate /proc", 0},
		{"dev root", []StageTarget{{Rel: "dev"}}, "overlaps substrate /dev", 0},
		{"dev child", []StageTarget{{Rel: "dev/null"}}, "overlaps substrate /dev", 0},
		{"duplicate targets", []StageTarget{{Rel: "src", Dir: true}, {Rel: "src", Dir: false}}, "overlapping target", 0},
		{"parent then child", []StageTarget{{Rel: "a", Dir: true}, {Rel: "a/b", Dir: true}}, "overlapping target", 0},
		{"child then parent", []StageTarget{{Rel: "a/b", Dir: true}, {Rel: "a", Dir: true}}, "overlapping target", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := StageRoot(canonTempDir(t), tc.targets)
			if err == nil {
				t.Fatalf("StageRoot(%+v) succeeded, want error", tc.targets)
			}
			if tc.wantErrno != 0 && !errors.Is(err, tc.wantErrno) {
				t.Fatalf("StageRoot(%+v) = %v, want %v", tc.targets, err, tc.wantErrno)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("StageRoot(%+v) = %v, want %q", tc.targets, err, tc.wantErr)
			}
		})
	}

	base := canonTempDir(t)
	missingRoot := filepath.Join(base, "absent")
	if err := StageRoot(missingRoot, nil); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("StageRoot(missing root) = %v, want ENOENT", err)
	}
	if err := StageRoot("relative/root", nil); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("StageRoot(relative root) = %v, want EINVAL", err)
	}
	fileRoot := filepath.Join(base, "file")
	if err := os.WriteFile(fileRoot, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := StageRoot(fileRoot, nil); !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("StageRoot(file root) = %v, want ENOTDIR", err)
	}
	linkRoot := filepath.Join(base, "link-root")
	if err := os.Symlink(base, linkRoot); err != nil {
		t.Fatal(err)
	}
	if err := StageRoot(linkRoot, nil); !errors.Is(err, unix.ENOTDIR) && !errors.Is(err, unix.ELOOP) {
		t.Fatalf("StageRoot(symlink root) = %v, want ENOTDIR or ELOOP", err)
	}
	if os.Geteuid() != 0 {
		closedRoot := filepath.Join(base, "closed-root")
		if err := os.Mkdir(closedRoot, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(closedRoot, 0o700) })
		if err := StageRoot(closedRoot, nil); !errors.Is(err, unix.EACCES) {
			t.Fatalf("StageRoot(0000 root) = %v, want EACCES", err)
		}
		if err := StageRoot(canonTempDir(t), nil); !errors.Is(err, unix.EPERM) {
			t.Fatalf("StageRoot(unprivileged tmpfs) = %v, want EPERM", err)
		}
	}

	root := canonTempDir(t)
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "existing"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nowhere", filepath.Join(root, "etc", "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("etc", filepath.Join(root, "link-dir")); err != nil {
		t.Fatal(err)
	}
	// Target already existing on disk (regular file or dangling symlink) fails closed.
	for _, rel := range []string{"etc/existing", "etc/dangling"} {
		if err := StageRoot(root, []StageTarget{{Rel: rel, Dir: false}}); err == nil || !strings.Contains(err.Error(), "exists on disk") {
			t.Fatalf("StageRoot(existing target %s) = %v, want exists on disk", rel, err)
		}
	}
	// Intermediate ancestor that is a regular file or symlink fails closed via Openat.
	if err := StageRoot(root, []StageTarget{{Rel: "etc/existing/sub", Dir: true}}); !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("StageRoot(file ancestor) = %v, want ENOTDIR", err)
	}
	if err := StageRoot(root, []StageTarget{{Rel: "link-dir/sub", Dir: true}}); !errors.Is(err, unix.ENOTDIR) && !errors.Is(err, unix.ELOOP) {
		t.Fatalf("StageRoot(symlink ancestor) = %v, want ENOTDIR or ELOOP", err)
	}
}

func canonTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func openFDCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestPinnedOpenAndBindNoFollowRefusals(t *testing.T) {
	base := canonTempDir(t)
	realDir := filepath.Join(base, "real-dir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(base, "real-file")
	if err := os.WriteFile(realFile, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	hostSecretDir := filepath.Join(base, "host-secret-dir")
	if err := os.Mkdir(hostSecretDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hostSecretFile := filepath.Join(base, "host-secret-file")
	if err := os.WriteFile(hostSecretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkToDir := filepath.Join(base, "link-to-dir")
	if err := os.Symlink(hostSecretDir, linkToDir); err != nil {
		t.Fatal(err)
	}
	linkToFile := filepath.Join(base, "link-to-file")
	if err := os.Symlink(hostSecretFile, linkToFile); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nowhere"), danglingLink); err != nil {
		t.Fatal(err)
	}

	baseFD, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(baseFD)

	beforeFDs := openFDCount(t)

	// Valid positive controls for openPinnedAt.
	dirFD, err := openPinnedAt(baseFD, "real-dir", true)
	if err != nil {
		t.Fatalf("openPinnedAt(real-dir, true): %v", err)
	}
	_ = unix.Close(dirFD)

	fileFD, err := openPinnedAt(baseFD, "real-file", false)
	if err != nil {
		t.Fatalf("openPinnedAt(real-file, false): %v", err)
	}
	_ = unix.Close(fileFD)

	for _, tc := range []struct {
		name      string
		entry     string
		wantDir   bool
		wantErrno syscall.Errno
	}{
		{"missing entry", "missing", true, unix.ENOENT},
		{"symlink to dir when wantDir=true", "link-to-dir", true, unix.ELOOP},
		{"symlink to dir when wantDir=false", "link-to-dir", false, unix.ELOOP},
		{"symlink to file when wantDir=false", "link-to-file", false, unix.ELOOP},
		{"symlink to file when wantDir=true", "link-to-file", true, unix.ELOOP},
		{"dangling symlink", "dangling", false, unix.ELOOP},
		{"file when wantDir=true", "real-file", true, unix.ENOTDIR},
		{"dir when wantDir=false", "real-dir", false, unix.EISDIR},
	} {
		fd, err := openPinnedAt(baseFD, tc.entry, tc.wantDir)
		if !errors.Is(err, tc.wantErrno) || fd != -1 {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			t.Fatalf("%s: openPinnedAt(%q, %v) = (%d, %v), want (-1, %v)", tc.name, tc.entry, tc.wantDir, fd, err, tc.wantErrno)
		}
	}

	// bindPinnedAt closes srcFD when dstFD lookup fails and fails closed on srcFD faults.
	if err := bindPinnedAt(baseFD, "link-to-dir", baseFD, "real-dir", true); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("bindPinnedAt(symlink src): %v, want ELOOP", err)
	}
	if err := bindPinnedAt(baseFD, "real-dir", baseFD, "link-to-dir", true); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("bindPinnedAt(symlink dst): %v, want ELOOP", err)
	}
	if err := bindPinnedAt(baseFD, "real-dir", baseFD, "missing", true); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("bindPinnedAt(missing dst): %v, want ENOENT", err)
	}

	// Tree fixture for BindMountNoFollowInRoot refusal matrix.
	root := filepath.Join(base, "root")
	for _, d := range []string{
		filepath.Join(root, "sub", "target-dir"),
		filepath.Join(base, "src-parent", "src-dir"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "target-file"), []byte("stub"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file-mid"), []byte("mid"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostSecretDir, filepath.Join(root, "link-mid")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostSecretDir, filepath.Join(root, "sub", "link-leaf-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostSecretFile, filepath.Join(root, "sub", "link-leaf-file")); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(base, "src-parent", "src-dir")
	srcFile := filepath.Join(base, "src-parent", "src-file")
	if err := os.WriteFile(srcFile, []byte("src"), 0o644); err != nil {
		t.Fatal(err)
	}
	srcParentLink := filepath.Join(base, "src-parent-link")
	if err := os.Symlink(hostSecretDir, srcParentLink); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		src       string
		root      string
		relTarget string
		wantErrno syscall.Errno
	}{
		{"empty root", srcDir, "", "sub/target-dir", unix.EINVAL},
		{"relative root", srcDir, "rel/root", "sub/target-dir", unix.EINVAL},
		{"nul in root", srcDir, root + "\x00bad", "sub/target-dir", unix.EINVAL},
		{"missing root", srcDir, filepath.Join(base, "no-such-root"), "sub/target-dir", unix.ENOENT},
		{"symlink root", srcDir, linkToDir, "sub/target-dir", unix.ELOOP},
		{"file root", srcDir, realFile, "sub/target-dir", unix.ENOTDIR},
		{"empty relTarget", srcDir, root, "", unix.EINVAL},
		{"leading slash relTarget", srcDir, root, "/sub/target-dir", unix.EINVAL},
		{"trailing slash relTarget", srcDir, root, "sub/target-dir/", unix.EINVAL},
		{"double slash relTarget", srcDir, root, "sub//target-dir", unix.EINVAL},
		{"dot relTarget", srcDir, root, ".", unix.EINVAL},
		{"nested dot relTarget", srcDir, root, "sub/./target-dir", unix.EINVAL},
		{"dotdot relTarget", srcDir, root, "..", unix.EINVAL},
		{"nested dotdot relTarget", srcDir, root, "sub/../target-dir", unix.EINVAL},
		{"nul in relTarget", srcDir, root, "sub\x00bad", unix.EINVAL},
		{"missing relTarget", srcDir, root, "sub/absent", unix.ENOENT},
		{"file intermediate in relTarget", srcDir, root, "file-mid/child", unix.ENOTDIR},
		{"symlink intermediate in relTarget", srcDir, root, "link-mid/child", unix.ELOOP},
		{"symlink dir leaf in relTarget", srcDir, root, "sub/link-leaf-dir", unix.ELOOP},
		{"symlink file leaf in relTarget", srcFile, root, "sub/link-leaf-file", unix.ELOOP},
		{"empty srcPath", "", root, "sub/target-dir", unix.EINVAL},
		{"relative srcPath", "rel/src", root, "sub/target-dir", unix.EINVAL},
		{"nul in srcPath", srcDir + "\x00bad", root, "sub/target-dir", unix.EINVAL},
		{"dotdot in srcPath", srcDir + "/..", root, "sub/target-dir", unix.EINVAL},
		{"missing srcPath", filepath.Join(base, "no-such-src"), root, "sub/target-dir", unix.ENOENT},
		{"symlink leaf srcPath (dir)", linkToDir, root, "sub/target-dir", unix.ELOOP},
		{"symlink leaf srcPath (file)", linkToFile, root, "sub/target-file", unix.ELOOP},
		{"symlink intermediate srcPath", filepath.Join(srcParentLink, "child"), root, "sub/target-dir", unix.ELOOP},
		{"dir src onto file target", srcDir, root, "sub/target-file", unix.EISDIR},
		{"file src onto dir target", srcFile, root, "sub/target-dir", unix.ENOTDIR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := BindMountNoFollowInRoot(tc.src, tc.root, tc.relTarget)
			if !errors.Is(err, tc.wantErrno) {
				t.Fatalf("BindMountNoFollowInRoot(%q, %q, %q) = %v, want %v", tc.src, tc.root, tc.relTarget, err, tc.wantErrno)
			}
			if !strings.HasPrefix(err.Error(), "bind ") {
				t.Fatalf("error %q lacks 'bind ' prefix", err.Error())
			}
		})
	}

	if os.Geteuid() != 0 {
		if err := BindMountNoFollowInRoot(srcDir, root, "sub/target-dir"); !errors.Is(err, unix.EPERM) {
			t.Fatalf("unprivileged BindMountNoFollowInRoot = %v, want EPERM", err)
		}
	}

	if afterFDs := openFDCount(t); afterFDs != beforeFDs {
		t.Fatalf("descriptor leak across refusal cases: FDs before=%d after=%d", beforeFDs, afterFDs)
	}
}

const pinnedMountHelperEnv = "NSLINUX_PINNED_MOUNT_HELPER"

func TestPinnedMountNamespaceHelper(t *testing.T) {
	if os.Getenv(pinnedMountHelperEnv) != "1" {
		return
	}
	if err := PrivatizeMounts(); err != nil {
		t.Fatalf("PrivatizeMounts: %v", err)
	}

	base := canonTempDir(t)
	hostCanaryDir := filepath.Join(base, "host-canary-dir")
	if err := os.Mkdir(hostCanaryDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostCanaryDir, "canary.txt"), []byte("host-canary-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostCanaryFile := filepath.Join(base, "host-canary-file")
	if err := os.WriteFile(hostCanaryFile, []byte("host-canary-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	canaryDirMountBefore, err := MountID(hostCanaryDir)
	if err != nil {
		t.Fatal(err)
	}
	canaryFileMountBefore, err := MountID(hostCanaryFile)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Positive controls for BindMountNoFollowInRoot (including recursive submount,
	// execute-only 0111 intermediate directory, file bind, and "/" self-bind).
	root := filepath.Join(base, "root")
	for _, d := range []string{
		filepath.Join(root, "exec-only-mid", "dst-dir"),
		filepath.Join(root, "etc"),
		filepath.Join(base, "src-dir", "submount"),
		filepath.Join(base, "self-dir"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(root, "exec-only-mid"), 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "exec-only-mid"), 0o755) })
	if err := os.WriteFile(filepath.Join(root, "etc", "dst.conf"), nil, 0o444); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(base, "src-dir")
	if err := unix.Mount("tmpfs", filepath.Join(srcDir, "submount"), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=64k,mode=0755"); err != nil {
		t.Fatalf("mount nested tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(filepath.Join(srcDir, "submount"), unix.MNT_DETACH) })
	if err := os.WriteFile(filepath.Join(srcDir, "submount", "nested.txt"), []byte("recursive-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(base, "src.conf")
	if err := os.WriteFile(srcFile, []byte("file-bind-ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	beforeFDs := openFDCount(t)

	if err := BindMountNoFollowInRoot(srcDir, root, "exec-only-mid/dst-dir"); err != nil {
		t.Fatalf("BindMountNoFollowInRoot(dir through 0111 intermediate): %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(filepath.Join(root, "exec-only-mid", "dst-dir"), unix.MNT_DETACH) })
	if got, err := os.ReadFile(filepath.Join(root, "exec-only-mid", "dst-dir", "submount", "nested.txt")); err != nil || string(got) != "recursive-ok" {
		t.Fatalf("nested submount after BindMountNoFollowInRoot = %q, %v; want recursive-ok", got, err)
	}
	if err := BindMountNoFollowInRoot(srcFile, root, "etc/dst.conf"); err != nil {
		t.Fatalf("BindMountNoFollowInRoot(file): %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(filepath.Join(root, "etc", "dst.conf"), unix.MNT_DETACH) })
	if got, err := os.ReadFile(filepath.Join(root, "etc", "dst.conf")); err != nil || string(got) != "file-bind-ok" {
		t.Fatalf("file after BindMountNoFollowInRoot = %q, %v; want file-bind-ok", got, err)
	}
	selfDir := filepath.Join(base, "self-dir")
	if err := BindMountNoFollowInRoot(selfDir, "/", strings.TrimPrefix(selfDir, "/")); err != nil {
		t.Fatalf("BindMountNoFollowInRoot(root=/ self-bind): %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(selfDir, unix.MNT_DETACH) })

	// 2. Symlink-swap TOCTOU negative controls for BindMountNoFollowInRoot under CAP_SYS_ADMIN.
	swapRoot := filepath.Join(base, "swap-root")
	if err := os.MkdirAll(filepath.Join(swapRoot, "mid"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostCanaryDir, filepath.Join(swapRoot, "mid", "swapped-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostCanaryFile, filepath.Join(swapRoot, "mid", "swapped-file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base, filepath.Join(swapRoot, "swapped-mid")); err != nil {
		t.Fatal(err)
	}
	cleanDstDir := filepath.Join(swapRoot, "clean-dst-dir")
	if err := os.Mkdir(cleanDstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cleanDstFile := filepath.Join(swapRoot, "clean-dst-file")
	if err := os.WriteFile(cleanDstFile, []byte("untouched"), 0o444); err != nil {
		t.Fatal(err)
	}
	srcLinkDir := filepath.Join(base, "src-link-dir")
	if err := os.Symlink(hostCanaryDir, srcLinkDir); err != nil {
		t.Fatal(err)
	}
	srcLinkFile := filepath.Join(base, "src-link-file")
	if err := os.Symlink(hostCanaryFile, srcLinkFile); err != nil {
		t.Fatal(err)
	}
	srcMidLink := filepath.Join(base, "src-mid-link")
	if err := os.Symlink(base, srcMidLink); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		src       string
		relTarget string
	}{
		{"target dir leaf swapped to host symlink", srcDir, "mid/swapped-dir"},
		{"target file leaf swapped to host symlink", srcFile, "mid/swapped-file"},
		{"target intermediate swapped to host symlink", srcDir, "swapped-mid/host-canary-dir"},
		{"source dir leaf swapped to host symlink", srcLinkDir, "clean-dst-dir"},
		{"source file leaf swapped to host symlink", srcLinkFile, "clean-dst-file"},
		{"source intermediate swapped to host symlink", filepath.Join(srcMidLink, "host-canary-dir"), "clean-dst-dir"},
	} {
		if err := BindMountNoFollowInRoot(tc.src, swapRoot, tc.relTarget); !errors.Is(err, unix.ELOOP) {
			t.Fatalf("%s: BindMountNoFollowInRoot = %v, want ELOOP", tc.name, err)
		}
	}

	// Verify host canaries and clean targets were never mounted over or exposed.
	if mntAfter, err := MountID(hostCanaryDir); err != nil || mntAfter != canaryDirMountBefore {
		t.Fatalf("hostCanaryDir mount ID changed: before=%d after=%d err=%v", canaryDirMountBefore, mntAfter, err)
	}
	if mntAfter, err := MountID(hostCanaryFile); err != nil || mntAfter != canaryFileMountBefore {
		t.Fatalf("hostCanaryFile mount ID changed: before=%d after=%d err=%v", canaryFileMountBefore, mntAfter, err)
	}
	if got, err := os.ReadFile(filepath.Join(hostCanaryDir, "canary.txt")); err != nil || string(got) != "host-canary-dir" {
		t.Fatalf("hostCanaryDir/canary.txt = %q, %v; want host-canary-dir", got, err)
	}
	if ents, err := os.ReadDir(cleanDstDir); err != nil || len(ents) != 0 {
		t.Fatalf("cleanDstDir entries = %v, %v; want empty", ents, err)
	}
	if got, err := os.ReadFile(cleanDstFile); err != nil || string(got) != "untouched" {
		t.Fatalf("cleanDstFile = %q, %v; want untouched", got, err)
	}

	// 3. Deterministic StageRoot / materializeExpanded post-inspect TOCTOU controls:
	// inspectExpandedDir records entryBindDir / entryBindFile, then the entry inside
	// root is swapped on disk before materializeExpanded runs.
	for _, tc := range []struct {
		name      string
		swap      func(stageSrc string) error
		check     func(staged string) error
		wantErrno syscall.Errno
	}{
		{
			name: "source dir swapped to symlink pointing to host dir",
			swap: func(stageSrc string) error {
				if err := os.RemoveAll(filepath.Join(stageSrc, "dir-entry")); err != nil {
					return err
				}
				return os.Symlink(hostCanaryDir, filepath.Join(stageSrc, "dir-entry"))
			},
			check: func(staged string) error {
				ents, err := os.ReadDir(filepath.Join(staged, "dir-entry"))
				if err != nil {
					return err
				}
				if len(ents) != 0 {
					return fmt.Errorf("staged dir-entry leaked %d host entries", len(ents))
				}
				return nil
			},
			wantErrno: unix.ELOOP,
		},
		{
			name: "source file swapped to symlink pointing to host file",
			swap: func(stageSrc string) error {
				if err := os.Remove(filepath.Join(stageSrc, "file-entry")); err != nil {
					return err
				}
				return os.Symlink(hostCanaryFile, filepath.Join(stageSrc, "file-entry"))
			},
			check: func(staged string) error {
				got, err := os.ReadFile(filepath.Join(staged, "file-entry"))
				if err != nil {
					return err
				}
				if len(got) != 0 {
					return fmt.Errorf("staged file-entry leaked %q", got)
				}
				return nil
			},
			wantErrno: unix.ELOOP,
		},
		{
			name: "source dir swapped to regular file",
			swap: func(stageSrc string) error {
				if err := os.RemoveAll(filepath.Join(stageSrc, "dir-entry")); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(stageSrc, "dir-entry"), []byte("not-a-dir"), 0o644)
			},
			wantErrno: unix.ENOTDIR,
		},
		{
			name: "source file swapped to directory",
			swap: func(stageSrc string) error {
				if err := os.Remove(filepath.Join(stageSrc, "file-entry")); err != nil {
					return err
				}
				return os.Mkdir(filepath.Join(stageSrc, "file-entry"), 0o755)
			},
			wantErrno: unix.EISDIR,
		},
		{
			name: "nested expanded subdir entry swapped to symlink",
			swap: func(stageSrc string) error {
				if err := os.RemoveAll(filepath.Join(stageSrc, "nested", "sub-dir")); err != nil {
					return err
				}
				return os.Symlink(hostCanaryDir, filepath.Join(stageSrc, "nested", "sub-dir"))
			},
			wantErrno: unix.ELOOP,
		},
	} {
		stageSrc := filepath.Join(base, strings.ReplaceAll(tc.name, " ", "_"))
		for _, d := range []string{
			filepath.Join(stageSrc, "dir-entry"),
			filepath.Join(stageSrc, "nested", "sub-dir"),
		} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(stageSrc, "file-entry"), []byte("orig"), 0o644); err != nil {
			t.Fatal(err)
		}
		trieRoot, err := buildStageTrie([]StageTarget{{Rel: "nested/synth/target", Dir: true}})
		if err != nil {
			t.Fatal(err)
		}
		srcRootFD, err := openPinnedDirRDONLY(stageSrc)
		if err != nil {
			t.Fatal(err)
		}
		openFDs := []int{srcRootFD}
		plan, err := inspectExpandedDir(srcRootFD, "", trieRoot, &openFDs)
		if err != nil {
			for _, fd := range openFDs {
				_ = unix.Close(fd)
			}
			t.Fatal(err)
		}
		if err := tc.swap(stageSrc); err != nil {
			for _, fd := range openFDs {
				_ = unix.Close(fd)
			}
			t.Fatal(err)
		}
		staged := filepath.Join(base, "staged_"+strings.ReplaceAll(tc.name, " ", "_"))
		if err := os.Mkdir(staged, 0o755); err != nil {
			for _, fd := range openFDs {
				_ = unix.Close(fd)
			}
			t.Fatal(err)
		}
		if err := unix.Mount("tmpfs", staged, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=1m,mode=0755"); err != nil {
			for _, fd := range openFDs {
				_ = unix.Close(fd)
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Unmount(staged, unix.MNT_DETACH) })
		dstRootFD, err := openPinnedDirRDONLY(staged)
		if err != nil {
			for _, fd := range openFDs {
				_ = unix.Close(fd)
			}
			t.Fatal(err)
		}
		merr := materializeExpanded(plan, dstRootFD)
		_ = unix.Close(dstRootFD)
		for _, fd := range openFDs {
			_ = unix.Close(fd)
		}
		if !errors.Is(merr, tc.wantErrno) {
			t.Fatalf("%s: materializeExpanded = %v, want %v", tc.name, merr, tc.wantErrno)
		}
		if tc.check != nil {
			if err := tc.check(staged); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
	}

	if afterFDs := openFDCount(t); afterFDs != beforeFDs {
		t.Fatalf("descriptor leak in namespace mount checks: FDs before=%d after=%d", beforeFDs, afterFDs)
	}
}

func TestPinnedMountSymlinkSwapIsolation(t *testing.T) {
	childArgs := []string{"-test.run=^TestPinnedMountNamespaceHelper$"}
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-test.gocoverdir=") {
			childArgs = append(childArgs, a)
		}
	}
	cmd := exec.Command(os.Args[0], childArgs...)
	cmd.Env = append(os.Environ(), pinnedMountHelperEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EINVAL) {
			testdemand.Live(t, "SANDBOX_TEST_REQUIRE_USERNS", fmt.Sprintf("user namespaces unavailable: %v (%s)", err, out))
			return
		}
		t.Fatalf("pinned mount namespace helper failed: %v\n%s", err, out)
	}
}

const stageRootHelperEnv = "NSLINUX_STAGEROOT_HELPER"

func TestStageRootNamespaceHelper(t *testing.T) {
	mode := os.Getenv(stageRootHelperEnv)
	if mode == "" {
		return
	}
	root := os.Getenv("NSLINUX_STAGEROOT_DIR")
	roSrc := os.Getenv("NSLINUX_STAGEROOT_RO_DIR")
	rwSrc := os.Getenv("NSLINUX_STAGEROOT_RW_DIR")
	roFile := os.Getenv("NSLINUX_STAGEROOT_RO_FILE")
	rwNested := os.Getenv("NSLINUX_STAGEROOT_RW_NESTED")
	tmpScratch := os.Getenv("NSLINUX_STAGEROOT_TMP")
	coverDir := os.Getenv("NSLINUX_STAGEROOT_COVERDIR")

	if err := PrivatizeMounts(); err != nil {
		t.Fatalf("PrivatizeMounts: %v", err)
	}
	if mode == "premounted" {
		if err := BindMountNoFollowInRoot(root, "/", strings.TrimPrefix(root, "/")); err != nil {
			t.Fatalf("premount self-bind: %v", err)
		}
	}
	targets := []StageTarget{
		{Rel: "ro_src", Dir: true},
		{Rel: "scratch", Dir: true},
		{Rel: "work/deep/rw", Dir: true},
		{Rel: "work/deep/ro.txt", Dir: false},
		{Rel: "etc/sub/work", Dir: true},
	}
	if coverDir != "" {
		targets = append(targets, StageTarget{Rel: strings.TrimPrefix(coverDir, "/"), Dir: true})
	}
	if err := StageRoot(root, targets); err != nil {
		t.Fatalf("StageRoot: %v", err)
	}

	binds := []struct {
		src, rel string
	}{
		{roSrc, "ro_src"},
		{tmpScratch, "scratch"},
		{rwSrc, "work/deep/rw"},
		{roFile, "work/deep/ro.txt"},
		{rwNested, "etc/sub/work"},
	}
	if coverDir != "" {
		binds = append(binds, struct{ src, rel string }{coverDir, strings.TrimPrefix(coverDir, "/")})
	}
	for _, b := range binds {
		if err := BindMountNoFollowInRoot(b.src, root, b.rel); err != nil {
			t.Fatalf("BindMountNoFollowInRoot(%s -> %s/%s): %v", b.src, root, b.rel, err)
		}
	}
	if err := MountSubstrate(root); err != nil {
		t.Fatalf("MountSubstrate: %v", err)
	}
	if err := PivotRoot(root); err != nil {
		t.Fatalf("PivotRoot: %v", err)
	}
	writable := []string{"/scratch", "/work/deep/rw", "/etc/sub/work"}
	if coverDir != "" {
		writable = append(writable, coverDir)
	}
	readOnly := []string{"/ro_src", "/work/deep/ro.txt"}
	if err := RemountHostReadOnly(writable, readOnly, "/proc/self/mountinfo"); err != nil {
		t.Fatalf("RemountHostReadOnly: %v", err)
	}

	for _, roPath := range []string{"/", "/work", "/work/deep", "/etc/sub", "/ro_src", "/work/deep/ro.txt"} {
		var sfs unix.Statfs_t
		if err := unix.Statfs(roPath, &sfs); err != nil {
			t.Fatalf("Statfs(%s): %v", roPath, err)
		}
		if sfs.Flags&unix.ST_RDONLY == 0 || sfs.Flags&unix.ST_NODEV == 0 {
			t.Fatalf("Statfs(%s) flags = %#x, want ST_RDONLY|ST_NODEV", roPath, sfs.Flags)
		}
	}
	for _, probe := range []string{"/root-probe", "/work/probe", "/work/deep/probe", "/etc/sub/probe", "/ro_src/probe"} {
		if err := os.WriteFile(probe, []byte("x"), 0o644); !errors.Is(err, unix.EROFS) {
			t.Fatalf("WriteFile(%s) = %v, want EROFS", probe, err)
		}
	}
	if err := os.WriteFile("/work/deep/rw/ok", []byte("rw1"), 0o644); err != nil {
		t.Fatalf("write /work/deep/rw/ok: %v", err)
	}
	if err := os.WriteFile("/etc/sub/work/ok", []byte("rw2"), 0o644); err != nil {
		t.Fatalf("write /etc/sub/work/ok: %v", err)
	}
	if got, err := os.ReadFile("/etc/sub/keep.txt"); err != nil || string(got) != "keep" {
		t.Fatalf("ReadFile(/etc/sub/keep.txt) = %q, %v; want keep", got, err)
	}
	if got, err := os.ReadFile("/work/deep/ro.txt"); err != nil || string(got) != "ro-file" {
		t.Fatalf("ReadFile(/work/deep/ro.txt) = %q, %v; want ro-file", got, err)
	}
	wantLongTarget := "/" + strings.Repeat("long-segment-", 20) + "leaf"
	if got, err := os.Readlink("/long-link"); err != nil || got != wantLongTarget {
		t.Fatalf("Readlink(/long-link) = %q, %v; want %q", got, err, wantLongTarget)
	}
	if got, err := os.Readlink("/etc/sub/dangling"); err != nil || got != "/missing/target" {
		t.Fatalf("Readlink(/etc/sub/dangling) = %q, %v; want /missing/target", got, err)
	}
}

func TestStageRootRecursiveAndReadOnlyRemount(t *testing.T) {
	for _, mode := range []string{"plain", "premounted"} {
		t.Run(mode, func(t *testing.T) {
			root := canonTempDir(t)
			for _, d := range []string{
				filepath.Join(root, "proc"),
				filepath.Join(root, "dev"),
				filepath.Join(root, "etc", "sub", "child"),
			} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "top.txt"), []byte("top"), 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "etc", "sub", "keep.txt"), []byte("keep"), 0o444); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "etc", "sub", "child", "item"), []byte("item"), 0o444); err != nil {
				t.Fatal(err)
			}
			longTarget := "/" + strings.Repeat("long-segment-", 20) + "leaf"
			if err := os.Symlink(longTarget, filepath.Join(root, "long-link")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/missing/target", filepath.Join(root, "etc", "sub", "dangling")); err != nil {
				t.Fatal(err)
			}

			// Lock root and its subdirectories 0555 read-only on disk before staging.
			var dirs []string
			if err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				if fi.IsDir() {
					dirs = append(dirs, p)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for i := len(dirs) - 1; i >= 0; i-- {
				if err := os.Chmod(dirs[i], 0o555); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				for _, d := range dirs {
					_ = os.Chmod(d, 0o755)
				}
			})

			snapDir := func() string {
				var b strings.Builder
				if err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
					if err != nil {
						return err
					}
					rel, _ := filepath.Rel(root, p)
					fmt.Fprintf(&b, "%s %v %d %d\n", rel, fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				return b.String()
			}
			before := snapDir()

			roSrc := canonTempDir(t)
			if err := os.WriteFile(filepath.Join(roSrc, "src.txt"), []byte("ro"), 0o644); err != nil {
				t.Fatal(err)
			}
			rwSrc := canonTempDir(t)
			rwNested := canonTempDir(t)
			roFile := filepath.Join(canonTempDir(t), "ro.txt")
			if err := os.WriteFile(roFile, []byte("ro-file"), 0o644); err != nil {
				t.Fatal(err)
			}
			tmpScratch := canonTempDir(t)
			coverDir := os.Getenv("GOCOVERDIR")
			var childArgs []string
			childArgs = append(childArgs, "-test.run=^TestStageRootNamespaceHelper$")
			hasCoverFlag := false
			for _, a := range os.Args[1:] {
				if v, ok := strings.CutPrefix(a, "-test.gocoverdir="); ok && v != "" {
					coverDir = v
					hasCoverFlag = true
				}
			}
			if coverDir != "" {
				resolvedCoverDir, err := filepath.EvalSymlinks(coverDir)
				if err != nil {
					t.Fatalf("EvalSymlinks(coverDir %q): %v", coverDir, err)
				}
				coverDir = resolvedCoverDir
				if hasCoverFlag {
					childArgs = append(childArgs, "-test.gocoverdir="+coverDir)
				}
			}

			cmd := exec.Command(os.Args[0], childArgs...)
			cmd.Env = append(os.Environ(),
				stageRootHelperEnv+"="+mode,
				"NSLINUX_STAGEROOT_DIR="+root,
				"NSLINUX_STAGEROOT_RO_DIR="+roSrc,
				"NSLINUX_STAGEROOT_RW_DIR="+rwSrc,
				"NSLINUX_STAGEROOT_RO_FILE="+roFile,
				"NSLINUX_STAGEROOT_RW_NESTED="+rwNested,
				"NSLINUX_STAGEROOT_TMP="+tmpScratch,
				"NSLINUX_STAGEROOT_COVERDIR="+coverDir,
			)
			if coverDir != "" {
				cmd.Env = append(cmd.Env, "GOCOVERDIR="+coverDir)
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID,
				UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EINVAL) {
					testdemand.Live(t, "SANDBOX_TEST_REQUIRE_USERNS", fmt.Sprintf("user namespaces unavailable: %v (%s)", err, out))
					return
				}
				t.Fatalf("StageRoot helper failed: %v\n%s", err, out)
			}

			if after := snapDir(); after != before {
				t.Fatalf("StageRoot mutated 0555 root on disk:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if got, err := os.ReadFile(filepath.Join(rwSrc, "ok")); err != nil || string(got) != "rw1" {
				t.Fatalf("host rwSrc/ok = %q, %v; want rw1", got, err)
			}
			if got, err := os.ReadFile(filepath.Join(rwNested, "ok")); err != nil || string(got) != "rw2" {
				t.Fatalf("host rwNested/ok = %q, %v; want rw2", got, err)
			}
		})
	}
}
