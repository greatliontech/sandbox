//go:build linux

package nslinux

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func FuzzParseMountinfoAndCovers(f *testing.F) {
	f.Add([]byte("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n23 22 0:20 / /proc rw,nosuid,nodev,noexec - proc proc rw\n24 22 8:1 /tmp/a\\040b /mnt/x\\011y rw - ext4 /dev/sda1 rw\n"), "/mnt/x\ty/sub")
	f.Add([]byte("30 1 8:1 / / rw - ext4 /dev/sda1 rw\n31 30 0:40 /src\rcr\u00a0nbsp\u202fnnbsp /mnt/cr\rdir\u00a0nbsp\u202fnnbsp rw - fuse.my\\040fs src rw\n"), "/mnt/cr\rdir\u00a0nbsp\u202fnnbsp/leaf")
	f.Add([]byte("1 2 0:1 / /a rw - tmpfs tmpfs rw\n2 1 0:1 / /a/b rw - tmpfs tmpfs rw\n"), "/a/b/c")
	f.Add([]byte("10 10 0:1 / / rw - tmpfs tmpfs rw\n"), "/")
	f.Add([]byte("0 0 0 0 0\n1 0 0 0 /"), "0")
	f.Add([]byte("22 0 0 0 /\n0 22 0 0 00\n0 0 0 0 0"), "0")
	f.Add([]byte("malformed\n1 2 3\n"), "/foo")
	f.Fuzz(func(t *testing.T, data []byte, probePath string) {
		if len(data) > 8<<10 || len(probePath) > 4<<10 {
			return
		}
		unesc := unescapeMountinfo(probePath)
		if len(unesc) > len(probePath) {
			t.Fatalf("unescapeMountinfo(%q) grew length: %d > %d", probePath, len(unesc), len(probePath))
		}
		recs := ParseMountinfo(data)
		byPoint := make(map[string]int, len(recs))
		for _, r := range recs {
			byPoint[r.Point] = r.ID
		}
		mountID := func(p string) (int, error) {
			if id, ok := byPoint[p]; ok {
				return id, nil
			}
			return 0, ErrUnlisted
		}
		m := NewMounts(recs, mountID)
		limit := min(len(recs), 64)
		for _, r := range recs[:limit] {
			_ = m.Covers(r, probePath)
		}
		visible, unread := m.Beneath(probePath)
		for _, r := range visible {
			if !beneathPath(r.Point, probePath) {
				t.Fatalf("Beneath(%q) visible %q not beneath probePath", probePath, r.Point)
			}
		}
		for _, r := range unread {
			if !beneathPath(r.Point, probePath) {
				t.Fatalf("Beneath(%q) unread %q not beneath probePath", probePath, r.Point)
			}
		}
		uid := func(string) (uint32, error) { return 65534, nil }
		if got, err := hostReadOnlyMounts(data, nil, nil, mountID, uid, 0); err == nil {
			if len(got) > len(recs) {
				t.Fatalf("hostReadOnlyMounts returned %d entries > %d records", len(got), len(recs))
			}
			for _, mp := range got {
				if isSubstratePath(mp) {
					t.Fatalf("hostReadOnlyMounts included substrate path %q", mp)
				}
			}
		}
		if got, err := hostReadOnlyMounts(data, nil, []string{probePath}, mountID, uid, 0); err == nil {
			clean := filepath.Clean(probePath)
			if !slices.Contains(got, clean) {
				t.Fatalf("hostReadOnlyMounts(readOnly=%q) succeeded without %q in %v", probePath, clean, got)
			}
		}
	})
}

func FuzzParseCgroupAndSystemd(f *testing.F) {
	f.Add([]byte("0::/user.slice/user-1000.slice/session-1.scope\n"), []byte("Delegate=yes\nDelegateControllers=memory pids\nOOMPolicy=continue\n"), "/sys/fs/cgroup")
	f.Add([]byte("12:pids:/foo\n0::/../../escape\n"), []byte("Delegate=no\r\nOOMPolicy=stop\r\n"), "/sys/fs/cgroup")
	f.Add([]byte("0::/user.slice/user@1000.service/app.slice/app.service\n"), []byte("Delegate=yes\nDelegateControllers=memory pids\nOOMPolicy=continue\n"), "/sys/fs/cgroup")
	f.Add([]byte("0::/\n"), []byte("noequals\n=emptykey\nDelegate=\n"), "/sys/fs/cgroup")
	f.Add([]byte("cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid 0 0\n"), []byte("frozen 1\n"), "/sys/fs/cgroup")
	f.Fuzz(func(t *testing.T, cgData, showData []byte, root string) {
		if len(cgData) > 16<<10 || len(showData) > 16<<10 || len(root) > 1<<10 {
			return
		}
		props := parseSystemdShow(showData)
		controllers := []string{"memory", "pids"}
		scopeOK := systemdPropsAllow(props, "test.scope", controllers)
		serviceOK := systemdPropsAllow(props, "test.service", controllers)
		if props.Delegate != "yes" || props.OOMPolicy == "stop" || props.OOMPolicy == "kill" {
			if scopeOK || serviceOK {
				t.Fatalf("systemdPropsAllow accepted disallowed props %+v (scope=%v service=%v)", props, scopeOK, serviceOK)
			}
		}
		if props.OOMPolicy != "continue" && serviceOK {
			t.Fatalf("systemdPropsAllow accepted service with OOMPolicy=%q", props.OOMPolicy)
		}

		rel, err := parseSelfCgroup(cgData)
		if err == nil {
			if !validCgroupRelPath(rel) {
				t.Fatalf("parseSelfCgroup returned invalid relative path %q", rel)
			}
			// A valid cgroup relative path must never contain traversal segments or NUL bytes.
			if strings.ContainsRune(rel, 0) {
				t.Fatalf("parseSelfCgroup admitted NUL byte in %q", rel)
			}
			if rel != "/" {
				for _, seg := range strings.Split(rel[1:], "/") {
					if seg == "" || seg == "." || seg == ".." {
						t.Fatalf("parseSelfCgroup admitted unsafe segment %q in %q", seg, rel)
					}
				}
			}
			joined := filepath.Join("/sys/fs/cgroup", rel)
			if !withinOrEqual(joined, "/sys/fs/cgroup") {
				t.Fatalf("valid cgroup rel %q escaped root: %q", rel, joined)
			}
			h := &Hierarchy{
				Root: "/sys/fs/cgroup",
				QuerySystemdUnit: func(context.Context, bool, string) (SystemdUnitProps, error) {
					return props, nil
				},
			}
			if ceil, cerr := h.placementCeiling(context.Background(), "/sys/fs/cgroup", joined, controllers); cerr == nil {
				if !withinOrEqual(ceil, "/sys/fs/cgroup") {
					t.Fatalf("placementCeiling(%q) escaped root: %q", joined, ceil)
				}
			}
		}
		_ = mountsHaveCgroup2(cgData, root)
		_ = eventsFrozen(showData)
	})
}
