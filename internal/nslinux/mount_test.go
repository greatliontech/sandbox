//go:build linux

package nslinux

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
