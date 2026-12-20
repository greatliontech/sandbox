//go:build darwin

package sandbox

import (
	"debug/macho"
	"encoding/binary"
	"path"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzSBPLStringAndProfile(f *testing.F) {
	f.Add("/tmp/root", "/tmp/grant", "/tmp/run", true, false)
	f.Add("", "/tmp/grant", "/tmp/run", true, false)
	f.Add("", "/tmp/grant", "", false, true)
	f.Add(`/tmp/has"quote\slash`, "/tmp/g", "", false, true)
	f.Add("/tmp/bad\nline", "/tmp/g", "", false, false)
	f.Add("/tmp/\xffinvalid", "/tmp/g", "", false, false)
	f.Fuzz(func(t *testing.T, root, grant, rt string, ro, network bool) {
		if len(root)+len(grant)+len(rt) > 8<<10 {
			return
		}
		hasControl := false
		for _, r := range root {
			if r < 0x20 || r == 0x7f {
				hasControl = true
				break
			}
		}
		q, qErr := sbplString(root)
		switch {
		case !utf8.ValidString(root):
			if qErr == nil || !strings.Contains(qErr.Error(), "is not valid UTF-8") {
				t.Fatalf("sbplString(%q) = (%q, %v), want invalid UTF-8 error", root, q, qErr)
			}
		case hasControl:
			if qErr == nil || !strings.Contains(qErr.Error(), "holds a control character") {
				t.Fatalf("sbplString(%q) = (%q, %v), want control character error", root, q, qErr)
			}
		case qErr != nil:
			t.Fatalf("sbplString(%q) failed on valid input: %v", root, qErr)
		default:
			if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
				t.Fatalf("sbplString(%q) = %q, missing outer quotes", root, q)
			}
			var unescaped strings.Builder
			for i := 1; i < len(q)-1; i++ {
				if q[i] < 0x20 || q[i] == 0x7f {
					t.Fatalf("sbplString(%q) emitted control byte 0x%02x", root, q[i])
				}
				if q[i] == '\\' {
					if i+1 >= len(q)-1 {
						t.Fatalf("sbplString(%q) ended with dangling backslash in %q", root, q)
					}
					next := q[i+1]
					if next != '"' && next != '\\' {
						t.Fatalf("sbplString(%q) escaped unexpected byte 0x%02x in %q", root, next, q)
					}
					unescaped.WriteByte(next)
					i++
					continue
				}
				if q[i] == '"' {
					t.Fatalf("sbplString(%q) emitted unescaped quote in %q", root, q)
				}
				unescaped.WriteByte(q[i])
			}
			if unescaped.String() != root {
				t.Fatalf("sbplString(%q) round-trip mismatch: got %q", root, unescaped.String())
			}
		}
		w := world{
			root:    root,
			runtime: rt,
			binds:   []bind{{Source: grant, Target: grant, ReadOnly: ro}},
		}
		prof, err := profile(Spec{Network: network}, w, "/usr/bin/true")
		if err != nil {
			return
		}
		if !strings.HasPrefix(prof, "(version 1)\n") {
			t.Fatalf("profile missing version header: %q", prof)
		}
		if root != "" {
			if !strings.Contains(prof, "(deny default)\n") || !strings.Contains(prof, `(deny file-write* (subpath "/cores"))`) {
				t.Fatalf("rooted profile missing deny default or /cores deny: %q", prof)
			}
		} else {
			if !strings.Contains(prof, "(allow default)\n(deny file-write*)\n") {
				t.Fatalf("rootless profile missing allow default + deny file-write*: %q", prof)
			}
			const wantDevs = `(allow file-write-data (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper"))` + "\n"
			if !strings.Contains(prof, wantDevs) {
				t.Fatalf("rootless profile missing standard device write rule: %q", prof)
			}
			gq, gErr := sbplString(grant)
			if grant != rt {
				if gErr != nil {
					t.Fatalf("profile succeeded with invalid grant target %q: %v", grant, gErr)
				}
				wantGrantRule := "(allow file-write* (subpath " + gq + "))\n"
				if ro && strings.Contains(prof, wantGrantRule) {
					t.Fatalf("rootless profile allowed writes to ReadOnly grant %q: %q", grant, prof)
				}
				if !ro && !strings.Contains(prof, wantGrantRule) {
					t.Fatalf("rootless profile missing write rule for ReadWrite grant %q: %q", grant, prof)
				}
			}
			if rt != "" {
				rtQ, rtErr := sbplString(rt)
				if rtErr != nil {
					t.Fatalf("profile succeeded with invalid runtime target %q: %v", rt, rtErr)
				}
				wantRTRule := "(allow file-write* (subpath " + rtQ + "))\n"
				if !strings.Contains(prof, wantRTRule) {
					t.Fatalf("rootless profile missing write rule for runtime dir %q: %q", rt, prof)
				}
			}
		}
	})
}

func FuzzMachOLoadAndImageRelative(f *testing.F) {
	f.Add("/usr/lib/libSystem.B.dylib", []byte{0x0e, 0, 0, 0, 24, 0, 0, 0, 12, 0, 0, 0, '/', 'u', 's', 'r', '/', 'l', 'i', 'b', '/', 'd', 0, 0})
	f.Add("/usr/lib/../../tmp/evil.dylib", []byte{0x27, 0, 0, 0, 16, 0, 0, 0, 12, 0, 0, 0, 'A', '=', '1', 0})
	f.Add("@rpath_evil/lib.dylib", []byte{0x18, 0, 0, 0x80, 12, 0, 0, 0, 99, 0, 0, 0})
	f.Add("@executable_path/../Frameworks/Foo.dylib", []byte{})
	f.Fuzz(func(t *testing.T, p string, rawLoad []byte) {
		if len(p) > 4<<10 || len(rawLoad) > 16<<10 {
			return
		}
		checkImageRelative(t, p)
		for _, bo := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			mf := &macho.File{FileHeader: macho.FileHeader{}}
			mf.ByteOrder = bo
			if name, _, ok := loadPath(mf, macho.LoadBytes(rawLoad)); ok {
				if strings.ContainsRune(name, 0) {
					t.Fatalf("loadPath returned name with NUL byte: %q", name)
				}
				checkImageRelative(t, name)
			}
		}
	})
}

func checkImageRelative(t *testing.T, p string) {
	t.Helper()
	if !imageRelative(p) {
		return
	}
	if strings.HasPrefix(p, "@") {
		for _, prefix := range []string{"@executable_path", "@loader_path", "@rpath"} {
			if p == prefix || strings.HasPrefix(p, prefix+"/") {
				return
			}
		}
		t.Fatalf("imageRelative(%q) accepted invalid @-prefix", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			t.Fatalf("imageRelative(%q) accepted substrate .. traversal", p)
		}
	}
	clean := path.Clean(p)
	if !strings.HasPrefix(clean, "/usr/lib/") && !strings.HasPrefix(clean, "/System/Library/") {
		t.Fatalf("imageRelative(%q) accepted non-substrate path %q", p, clean)
	}
}
