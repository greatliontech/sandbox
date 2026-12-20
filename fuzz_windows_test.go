//go:build windows

package sandbox

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func FuzzEnvBlockAndHasVar(f *testing.F) {
	f.Add("FOO=bar", "BAZ=qux", "foo")
	f.Add("BAD=a\x00b", "OK=1", "BAD")
	f.Add("", "A=1", "SystemRoot")
	f.Add("LOCALAPPDATA=C:\\Users\\a", "systemroot=C:\\Windows", "SYSTEMROOT")
	f.Fuzz(func(t *testing.T, kv1, kv2, lookup string) {
		if len(kv1)+len(kv2)+len(lookup) > 8<<10 {
			return
		}
		// Empty environment always produces [0, 0].
		emptyBlock, err := envBlock(nil)
		if err != nil || len(emptyBlock) != 2 || emptyBlock[0] != 0 || emptyBlock[1] != 0 {
			t.Fatalf("envBlock(nil) = (%v, %v), want ([0 0], nil)", emptyBlock, err)
		}

		for _, env := range [][]string{{kv1}, {kv1, kv2}} {
			_ = hasVar(env, lookup)
			if isASCII(lookup) {
				if hasVar(env, strings.ToLower(lookup)) != hasVar(env, strings.ToUpper(lookup)) {
					t.Fatalf("hasVar(%q, %q) not ASCII case-insensitive", env, lookup)
				}
			}
			if lookup != "" && !strings.ContainsRune(lookup, '=') {
				if !hasVar([]string{lookup + "=v"}, lookup) {
					t.Fatalf("hasVar([%q=v], %q) = false, want true", lookup, lookup)
				}
				if hasVar([]string{lookup + "X=v"}, lookup) {
					t.Fatalf("hasVar([%qX=v], %q) = true, want false", lookup, lookup)
				}
			}

			block, err := envBlock(env)
			invalid := false
			for _, kv := range env {
				if kv == "" || strings.ContainsRune(kv, 0) {
					invalid = true
					break
				}
			}
			if invalid {
				if !errors.Is(err, ErrUndeliverable) {
					t.Fatalf("envBlock(%q) = %v, want ErrUndeliverable", env, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("envBlock(%q) unexpected error: %v", env, err)
			}
			if len(block) < 3 || block[0] == 0 || block[len(block)-1] != 0 || block[len(block)-2] != 0 {
				t.Fatalf("envBlock(%q) malformed terminator: %v", env, block)
			}
			// No premature double-NUL may appear before the final terminator.
			for i := 0; i < len(block)-2; i++ {
				if block[i] == 0 && block[i+1] == 0 {
					t.Fatalf("envBlock(%q) emitted premature double-NUL at index %d", env, i)
				}
			}
		}
	})
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func FuzzResolveInTree(f *testing.F) {
	f.Add("/")
	f.Add("/file")
	f.Add("/file..")
	f.Add("/...")
	f.Add("/../file")
	f.Add("/dir/../file")
	f.Add("/../../etc/hosts")
	f.Add("/file\x00bad")
	f.Add("/\x00/../file")

	rawTree := f.TempDir()
	tree, err := canonical(rawTree)
	if err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, "dir"), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "file"), []byte("ok"), 0o644); err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, p string) {
		if len(p) > 4<<10 {
			return
		}
		fi, rel, err := resolveInTree(tree, p)
		if strings.ContainsRune(p, 0) {
			if !errors.Is(err, os.ErrInvalid) {
				t.Fatalf("resolveInTree(%q) = (%v, %q, %v), want os.ErrInvalid", p, fi, rel, err)
			}
			return
		}
		if err != nil {
			return
		}
		if fi == nil || !strings.HasPrefix(rel, "/") || path.Clean(rel) != rel || slices.Contains(strings.Split(rel, "/"), "..") {
			t.Fatalf("resolveInTree(%q) = (%v, %q, nil), invalid resolved path", p, fi, rel)
		}
		got, cerr := canonical(filepath.Join(tree, filepath.FromSlash(rel)))
		if cerr != nil || (got != tree && !strings.HasPrefix(got, tree+string(filepath.Separator))) {
			t.Fatalf("resolveInTree(%q) resolved outside tree %q -> (%q, %v)", p, tree, got, cerr)
		}
	})
}
