//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/greatliontech/sandbox/internal/nslinux"
)

func lockTreeReadOnly(t *testing.T, root string) {
	t.Helper()
	var dirs []string
	var files []string
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if fi.IsDir() {
			dirs = append(dirs, p)
		} else {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		fi, err := os.Lstat(f)
		if err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o444)
		if fi.Mode()&0o111 != 0 {
			mode = 0o555
		}
		if err := os.Chmod(f, mode); err != nil {
			t.Fatal(err)
		}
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
}

func foreignMachineELFBytes(t *testing.T, nativeELF []byte) []byte {
	t.Helper()
	if len(nativeELF) < 20 {
		t.Fatalf("native ELF too short: %d", len(nativeELF))
	}
	out := slices.Clone(nativeELF)
	var bo binary.ByteOrder = binary.LittleEndian
	if elf.Data(out[elf.EI_DATA]) == elf.ELFDATA2MSB {
		bo = binary.BigEndian
	}
	bo.PutUint16(out[18:20], uint16(elf.EM_MIPS))
	return out
}

// TestTargetedGrantsReadOnlyRootAndSkeletonSealing verifies that top-level
// and nested missing PathGrant.Targets (both directory and single-file
// grants, and even when Root already has real /proc and /dev directories)
// are synthesized in memory under a 0555 read-only Root with zero bytes
// or mtime mutations on disk, sealing "/", synthetic intermediate skeleton
// directories, Root entries, and ReadOnly grants MS_RDONLY|MS_NODEV while
// keeping ReadWrite grants and RuntimeDir writable.
func TestTargetedGrantsReadOnlyRootAndSkeletonSealing(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	withHost(t, hostFacts{})

	for _, tc := range []struct {
		name         string
		prestageSubs bool
		asInit       bool
	}{
		{"bare-root-supervised", false, false},
		{"prestaged-proc-dev-as-init", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roSrc := must(canonical(t.TempDir()))
			if err := os.WriteFile(filepath.Join(roSrc, "marker"), []byte("src-ro"), 0o644); err != nil {
				t.Fatal(err)
			}
			rwBuild := must(canonical(t.TempDir()))
			rwNested := must(canonical(t.TempDir()))
			roConf := filepath.Join(must(canonical(t.TempDir())), "custom.conf")
			if err := os.WriteFile(roConf, []byte("conf-ro"), 0o644); err != nil {
				t.Fatal(err)
			}
			roConf2 := filepath.Join(must(canonical(t.TempDir())), "second.conf")
			if err := os.WriteFile(roConf2, []byte("conf2-ro"), 0o644); err != nil {
				t.Fatal(err)
			}
			rwSingle := filepath.Join(must(canonical(t.TempDir())), "out.log")
			if err := os.WriteFile(rwSingle, []byte("initial"), 0o644); err != nil {
				t.Fatal(err)
			}
			runDir := must(canonical(t.TempDir()))

			tree := must(canonical(worldFixture(t, runDir)))
			if tc.prestageSubs {
				for _, sub := range []string{"proc", "dev"} {
					if err := os.Mkdir(filepath.Join(tree, sub), 0o555); err != nil {
						t.Fatal(err)
					}
				}
			}
			lockTreeReadOnly(t, tree)
			before := snapshot(t, tree)

			grants := []PathGrant{
				{Path: roSrc, Target: "/src", Access: ReadOnly},
				{Path: rwBuild, Target: "/build", Access: ReadWrite},
				{Path: rwNested, Target: "/mnt/sub/work", Access: ReadWrite},
				{Path: roConf, Target: "/etc/app/custom.conf", Access: ReadOnly},
				{Path: roConf2, Target: "/etc/second.conf", Access: ReadOnly},
				{Path: rwSingle, Target: "/var/log/out.log", Access: ReadWrite},
			}

			// Verify write refusal (EROFS) on "/", synthetic intermediate dirs
			// (/mnt, /mnt/sub, /etc/app, /var, /var/log), existing /etc, and
			// ReadOnly targets (/src, /etc/app/custom.conf), alongside successful
			// writes in ReadWrite targets (/build, /mnt/sub/work, /var/log/out.log,
			// and RuntimeDir).
			var writeOut bytes.Buffer
			writeTargets := []string{
				"/root-escape",
				"/mnt/escape",
				"/mnt/sub/escape",
				"/etc/escape",
				"/etc/app/escape",
				"/var/escape",
				"/var/log/escape",
				"/src/escape",
				"/etc/app/custom.conf",
				"/build/built.txt",
				"/mnt/sub/work/result.txt",
				"/var/log/out.log",
				runDir + "/rendezvous.sock",
			}
			sbWrite, err := New(Spec{
				Root:       tree,
				Exec:       "/world",
				Args:       append([]string{"write"}, writeTargets...),
				WorkDir:    "/mnt/sub",
				AsInit:     tc.asInit,
				PathGrants: grants,
				RuntimeDir: runDir,
				Stdout:     &writeOut,
				Stderr:     &writeOut,
			})
			if err != nil {
				t.Fatalf("New(write): %v", err)
			}
			if err := sbWrite.Start(context.Background()); err != nil {
				t.Fatalf("Start(write): %v", err)
			}
			if es, err := sbWrite.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait(write) = %+v, %v\n%s", es, err, writeOut.String())
			}
			wf := facts(writeOut.String())
			for _, roTarget := range []string{
				"/root-escape",
				"/mnt/escape",
				"/mnt/sub/escape",
				"/etc/escape",
				"/etc/app/escape",
				"/var/escape",
				"/var/log/escape",
				"/src/escape",
				"/etc/app/custom.conf",
			} {
				if wf[roTarget] != syscall.EROFS.Error() {
					t.Errorf("write %s = %q, want %q (EROFS)", roTarget, wf[roTarget], syscall.EROFS.Error())
				}
			}
			for _, rwTarget := range []string{
				"/build/built.txt",
				"/mnt/sub/work/result.txt",
				"/var/log/out.log",
				runDir + "/rendezvous.sock",
			} {
				if wf[rwTarget] != "ok" {
					t.Errorf("write %s = %q, want ok", rwTarget, wf[rwTarget])
				}
			}

			// Verify statfs MS_RDONLY|MS_NODEV flags across "/", synthetic dirs,
			// existing Root entries, and ReadOnly targets, and writable flags on
			// ReadWrite targets.
			var statfsOut bytes.Buffer
			statProbes := []string{"/", "/mnt", "/mnt/sub", "/etc", "/etc/tree-marker", "/etc/app", "/src", "/etc/app/custom.conf", "/build", "/mnt/sub/work", "/var/log/out.log"}
			sbStatfs, err := New(Spec{
				Root:       tree,
				Exec:       "/world",
				Args:       append([]string{"statfs"}, statProbes...),
				AsInit:     tc.asInit,
				PathGrants: grants,
				RuntimeDir: runDir,
				Stdout:     &statfsOut,
				Stderr:     &statfsOut,
			})
			if err != nil {
				t.Fatalf("New(statfs): %v", err)
			}
			if err := sbStatfs.Start(context.Background()); err != nil {
				t.Fatalf("Start(statfs): %v", err)
			}
			if es, err := sbStatfs.Wait(); err != nil || es.Code != 0 {
				t.Fatalf("Wait(statfs) = %+v, %v\n%s", es, err, statfsOut.String())
			}
			sf := facts(statfsOut.String())
			for _, p := range []string{"/", "/mnt", "/mnt/sub", "/etc", "/etc/tree-marker", "/etc/app", "/src", "/etc/app/custom.conf"} {
				if sf[p] != "rdonly:true,nodev:true" {
					t.Errorf("statfs(%s) = %q, want rdonly:true,nodev:true", p, sf[p])
				}
			}
			for _, p := range []string{"/build", "/mnt/sub/work", "/var/log/out.log"} {
				if !strings.HasPrefix(sf[p], "rdonly:false,") {
					t.Errorf("statfs(%s) = %q, want rdonly:false", p, sf[p])
				}
			}

			if after := snapshot(t, tree); after != before {
				t.Fatalf("0555 Root mutated on disk:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			for _, hostCheck := range []string{
				filepath.Join(rwBuild, "built.txt"),
				filepath.Join(rwNested, "result.txt"),
				rwSingle,
				filepath.Join(runDir, "rendezvous.sock"),
			} {
				if got, err := os.ReadFile(hostCheck); err != nil || string(got) != "ok" {
					t.Errorf("host %s = %q, %v; want ok", hostCheck, got, err)
				}
			}
		})
	}
}

// TestTargetedGrantsExecWorkDirAndExistingTargets verifies existing
// directory/file targets in Root, WorkDir inside targeted grants and across
// Root <-> Target symlinks, and Exec inside targeted grants (including
// shadowing a non-ELF or foreign-ABI file in Root, while refusing a
// foreign-ABI grant shadowing a valid native ELF in Root).
func TestTargetedGrantsExecWorkDirAndExistingTargets(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	withHost(t, hostFacts{})

	worldBytes, err := os.ReadFile(filepath.Join(worldTree, "world"))
	if err != nil {
		t.Fatal(err)
	}
	foreignBytes := foreignMachineELFBytes(t, worldBytes)

	t.Run("existing-dir-and-file-targets-and-exec-shadowing", func(t *testing.T) {
		tree := must(canonical(worldFixture(t)))
		// Place a non-ELF file at <Root>/build/bin and a foreign-ABI ELF at
		// <Root>/app.bin, both shadowed by targeted PathGrants carrying the
		// native world binary.
		if err := os.MkdirAll(filepath.Join(tree, "build"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "build", "bin"), []byte("not-an-elf"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "app.bin"), foreignBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/build", filepath.Join(tree, "link-to-build")); err != nil {
			t.Fatal(err)
		}

		srcHost := must(canonical(t.TempDir()))
		if err := os.MkdirAll(filepath.Join(srcHost, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcHost, "marker"), []byte("from-src"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc", filepath.Join(srcHost, "abs-etc")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../etc", filepath.Join(srcHost, "sub", "rel-etc")); err != nil {
			t.Fatal(err)
		}

		buildHost := must(canonical(t.TempDir()))
		if err := os.WriteFile(filepath.Join(buildHost, "bin"), worldBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		appFileHost := filepath.Join(must(canonical(t.TempDir())), "native-world")
		if err := os.WriteFile(appFileHost, worldBytes, 0o755); err != nil {
			t.Fatal(err)
		}

		lockTreeReadOnly(t, tree)
		before := snapshot(t, tree)

		grants := []PathGrant{
			{Path: srcHost, Target: "/src", Access: ReadOnly},
			{Path: buildHost, Target: "/build", Access: ReadWrite},
			{Path: appFileHost, Target: "/app.bin", Access: ReadOnly},
		}

		for _, runCase := range []struct {
			name    string
			exec    string
			workDir string
			wantCWD string
			wantExe string
		}{
			{"exec-in-build-workdir-build", "/build/bin", "/build", "/build", "/build/bin"},
			{"exec-via-root-symlink-workdir-src-sub", "/link-to-build/bin", "/src/sub", "/src/sub", "/build/bin"},
			{"exec-single-file-grant-workdir-abs-symlink-to-root", "/app.bin", "/src/abs-etc", "/etc", "/app.bin"},
			{"workdir-rel-dotdot-from-grant-to-root", "/build/bin", "/src/sub/rel-etc", "/etc", "/build/bin"},
			{"workdir-root-symlink-into-grant", "/app.bin", "/link-to-build", "/build", "/app.bin"},
		} {
			t.Run(runCase.name, func(t *testing.T) {
				var out bytes.Buffer
				sb, err := New(Spec{
					Root:       tree,
					Exec:       runCase.exec,
					Args:       []string{"/src", "/build"},
					WorkDir:    runCase.workDir,
					PathGrants: grants,
					Stdout:     &out,
					Stderr:     &out,
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if err := sb.Start(context.Background()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				if es, err := sb.Wait(); err != nil || es.Code != 0 {
					t.Fatalf("Wait = %+v, %v\n%s", es, err, out.String())
				}
				f := facts(out.String())
				if f["cwd"] != runCase.wantCWD || f["proc-exe"] != runCase.wantExe {
					t.Fatalf("cwd=%q proc-exe=%q, want %q and %q", f["cwd"], f["proc-exe"], runCase.wantCWD, runCase.wantExe)
				}
				if f["ro-read"] != `"from-src"` || f["ro-write-err"] != "true" || f["rw-write-err"] != "false" {
					t.Fatalf("grant facts = ro-read:%s ro-write-err:%s rw-write-err:%s", f["ro-read"], f["ro-write-err"], f["rw-write-err"])
				}
			})
		}

		if after := snapshot(t, tree); after != before {
			t.Fatalf("0555 Root mutated on disk:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("foreign-elf-grant-shadowing-native-root-refused-pre-clone", func(t *testing.T) {
		tree := must(canonical(worldFixture(t)))
		foreignFile := filepath.Join(t.TempDir(), "foreign-world")
		if err := os.WriteFile(foreignFile, foreignBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		// /world in tree is native, but the grant over /world shadows it with EM_MIPS.
		sb, err := New(Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: foreignFile, Target: "/world", Access: ReadOnly}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "built for") {
			t.Fatalf("Start = %v, want ErrUndeliverable naming foreign machine", err)
		}
		if sb.(*linuxSandbox).cmd != nil {
			t.Fatal("Start cloned a child before refusing foreign-ABI shadowed entrypoint")
		}
	})
}

// TestTargetedGrantRefusalMatrix exercises every pre-clone refusal rule
// for PathGrant.Target across rows, substrate paths, source checks, target
// walks, composed-world symlink escapes, and pairwise overlaps.
func TestTargetedGrantRefusalMatrix(t *testing.T) {
	requireTree(t)
	requireUserns(t)
	withHost(t, hostFacts{})

	assertRefused := func(t *testing.T, spec Spec, want string, wantErrno syscall.Errno) {
		t.Helper()
		sb, err := New(spec)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = sb.Start(context.Background())
		if err == nil {
			_ = sb.Destroy()
			t.Fatalf("Start succeeded, want ErrUndeliverable (%s)", want)
		}
		if sb.(*linuxSandbox).cmd != nil {
			t.Fatalf("Start cloned a child before refusing (%s): %v", want, err)
		}
		if !errors.Is(err, ErrUndeliverable) {
			t.Fatalf("Start = %v, want ErrUndeliverable", err)
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Fatalf("Start = %v, want message containing %q", err, want)
		}
		if wantErrno != 0 && !errors.Is(err, wantErrno) {
			t.Fatalf("Start = %v, want errno %v", err, wantErrno)
		}
	}

	t.Run("non-pivoted-rows-and-rootless", func(t *testing.T) {
		hostDir := must(canonical(t.TempDir()))
		tree := must(canonical(worldFixture(t, hostDir)))
		worldBin := filepath.Join(worldTree, "world")

		// Root == "" with Target != "" refused across Strong, OS, and Minimal.
		assertRefused(t, Spec{
			Exec:       worldBin,
			PathGrants: []PathGrant{{Path: hostDir, Target: "/src", Access: ReadOnly}},
		}, "target requires a Root", 0)

		// Root == "" on Strong also refuses a directory Exec, a regular-file WorkDir,
		// and an unlinked inherited working directory pre-clone.
		assertRefused(t, Spec{Exec: hostDir}, "is a directory", 0)
		assertRefused(t, Spec{Exec: worldBin, WorkDir: worldBin}, "is not a directory", 0)
		unlinkedWD := filepath.Join(t.TempDir(), "vanished-cwd")
		if err := os.Mkdir(unlinkedWD, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Run("unlinked-inherited-cwd", func(t *testing.T) {
			chdirForTest(t, unlinkedWD)
			if err := os.Remove(unlinkedWD); err != nil {
				t.Fatal(err)
			}
			assertRefused(t, Spec{Exec: worldBin}, "workdir:", syscall.ENOENT)
		})

		// Root == "" on OS refuses a foreign-ABI ELF entrypoint pre-clone.
		foreignBin := filepath.Join(t.TempDir(), "foreign-rootless")
		worldBytes, err := os.ReadFile(worldBin)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(foreignBin, foreignMachineELFBytes(t, worldBytes), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Run("linux-os-foreign-rootless", func(t *testing.T) {
			osHost(t)
			assertRefused(t, Spec{Exec: foreignBin}, "built for", 0)
		})

		// Linux OS row refuses Target != "" even when Target == Path and <Root>/<Path> exists.
		t.Run("linux-os-row", func(t *testing.T) {
			osHost(t)
			for _, tgt := range []string{"/src", hostDir} {
				assertRefused(t, Spec{
					Root:       tree,
					Exec:       "/world",
					PathGrants: []PathGrant{{Path: hostDir, Target: tgt, Access: ReadWrite}},
				}, "the os row cannot place grant", 0)
			}
		})

		// Linux Minimal row refuses Target != "" even when Target == Path.
		t.Run("linux-minimal-row", func(t *testing.T) {
			refused := errors.New("forced")
			withHost(t, hostFacts{namespaces: refused, netns: refused, seccompKill: refused, landlock: refused})
			for _, tgt := range []string{"/src", hostDir} {
				assertRefused(t, Spec{
					Root:       tree,
					Exec:       "/world",
					Network:    true,
					Limits:     Limits{CPUSeconds: 5},
					PathGrants: []PathGrant{{Path: hostDir, Target: tgt, Access: ReadWrite}},
				}, "the minimal row cannot place grant", 0)
			}
		})
	})

	t.Run("substrate-target-refused-before-disk-walk", func(t *testing.T) {
		tree := must(canonical(worldFixture(t)))
		// <Root>/dev is a directory and <Root>/proc is a regular file on disk,
		// while hostFile is a regular file: substrate target refusal must fire
		// before walking <Root>/<Target> on disk (never reporting kind-mismatch
		// or ENOTDIR).
		if err := os.Mkdir(filepath.Join(tree, "dev"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "proc"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		hostFile := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(hostFile, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		hostDir := t.TempDir()

		for _, tc := range []struct {
			src, tgt, want string
		}{
			{hostFile, "/dev", "overlaps Linux execution substrate /dev"},
			{hostFile, "/dev/sub", "overlaps Linux execution substrate /dev"},
			{hostDir, "/proc", "overlaps Linux execution substrate /proc"},
			{hostFile, "/proc/sub", "overlaps Linux execution substrate /proc"},
		} {
			assertRefused(t, Spec{
				Root:       tree,
				Exec:       "/world",
				PathGrants: []PathGrant{{Path: tc.src, Target: tc.tgt, Access: ReadOnly}},
			}, tc.want, 0)
		}

		// On OS row, r.refuses fires BEFORE the substrate target check.
		osHost(t)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostFile, Target: "/dev", Access: ReadWrite}},
		}, "the os row cannot place grant", 0)
	})

	t.Run("source-and-hardlink-refusals", func(t *testing.T) {
		withHost(t, hostFacts{})
		tree := must(canonical(worldFixture(t)))
		if err := os.WriteFile(filepath.Join(tree, "existing-target"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		linked := filepath.Join(t.TempDir(), "linked")
		if err := os.WriteFile(linked, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(linked, filepath.Join(t.TempDir(), "second-name")); err != nil {
			t.Fatal(err)
		}
		// Hard-linked file source refused both when <Root>/<Target> exists and when missing.
		for _, tgt := range []string{"/existing-target", "/missing/target"} {
			assertRefused(t, Spec{
				Root:       tree,
				Exec:       "/world",
				PathGrants: []PathGrant{{Path: linked, Target: tgt, Access: ReadOnly}},
			}, "names on the host", 0)
		}

		// Source equals, holds, or lies within Root.
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: tree, Target: "/src", Access: ReadOnly}},
		}, "is the tree", 0)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: filepath.Dir(tree), Target: "/src", Access: ReadOnly}},
		}, "holds the tree", 0)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: filepath.Join(tree, "etc"), Target: "/src", Access: ReadOnly}},
		}, "lies within the tree", 0)

		// Source missing, unclean, or overlapping Linux substrate device / hopping /proc.
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: filepath.Join(t.TempDir(), "missing"), Target: "/src", Access: ReadOnly}},
		}, "grant", syscall.ENOENT)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: "/tmp/../tmp", Target: "/src", Access: ReadOnly}},
		}, "not a clean absolute path", 0)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: "/dev/null", Target: "/null-copy", Access: ReadOnly}},
		}, "overlaps Linux execution substrate /dev", 0)

		safeDir := t.TempDir()
		hop := filepath.Join(t.TempDir(), "proc-hop")
		if err := os.Symlink("/proc/self/cwd", hop); err != nil {
			t.Fatal(err)
		}
		chdirForTest(t, safeDir)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hop, Target: "/src", Access: ReadOnly}},
		}, "overlaps Linux execution substrate /proc", 0)
	})

	t.Run("target-walk-symlinks-kinds-permissions-and-nametoolong", func(t *testing.T) {
		withHost(t, hostFacts{})
		tree := must(canonical(worldFixture(t)))
		hostDir := must(canonical(t.TempDir()))
		hostFile := filepath.Join(must(canonical(t.TempDir())), "f")
		if err := os.WriteFile(hostFile, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := os.Symlink("/etc", filepath.Join(tree, "leaf-link")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(tree, "real", "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real", filepath.Join(tree, "mid-link")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, "file-entry"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Leaf symlink and intermediate symlink in Root.
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/leaf-link", Access: ReadOnly}},
		}, "passes through a symlink in the tree (/leaf-link)", 0)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/mid-link/sub", Access: ReadOnly}},
		}, "passes through a symlink in the tree (/mid-link)", 0)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/mid-link/missing", Access: ReadOnly}},
		}, "passes through a symlink in the tree (/mid-link)", 0)

		// Non-directory intermediate component in Root -> ENOTDIR.
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/file-entry/sub", Access: ReadOnly}},
		}, "passes through non-directory /file-entry", syscall.ENOTDIR)

		// Existing leaf kind mismatch (dir vs file and file vs dir).
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/file-entry", Access: ReadOnly}},
		}, "is a directory on the host but a file in the tree", 0)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostFile, Target: "/etc", Access: ReadOnly}},
		}, "is a file on the host but a directory in the tree", 0)

		// Segment == 255 bytes is accepted, while > 255 bytes on first missing
		// segment and deeper missing segment is refused with ENAMETOOLONG.
		maxSeg := strings.Repeat("a", 255)
		if _, err := resolveWorld(Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/missing/" + maxSeg, Access: ReadOnly}},
		}, strongRow(), 0); err != nil {
			t.Fatalf("resolveWorld(255-byte missing segment) = %v, want nil", err)
		}
		longSeg := strings.Repeat("a", 256)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/" + longSeg, Access: ReadOnly}},
		}, "", syscall.ENAMETOOLONG)
		assertRefused(t, Spec{
			Root:       tree,
			Exec:       "/world",
			PathGrants: []PathGrant{{Path: hostDir, Target: "/missing/" + longSeg, Access: ReadOnly}},
		}, "", syscall.ENAMETOOLONG)

		if os.Geteuid() != 0 {
			// Unsearchable 0000 intermediate directory -> EACCES during target Lstat.
			closedDir := filepath.Join(tree, "closed")
			if err := os.Mkdir(closedDir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(closedDir, 0o755) })
			assertRefused(t, Spec{
				Root:       tree,
				Exec:       "/world",
				PathGrants: []PathGrant{{Path: hostDir, Target: "/closed/sub", Access: ReadOnly}},
			}, "", syscall.EACCES)

			// Searchable-but-unreadable 0111 expanded ancestor directory in Root ->
			// pre-clone EACCES from checkRootSubstrate os.Open check!
			execOnlyAnc := filepath.Join(tree, "execonly-anc", "readable-child")
			if err := os.MkdirAll(execOnlyAnc, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(tree, "execonly-anc"), 0o111); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(tree, "execonly-anc"), 0o755) })
			assertRefused(t, Spec{
				Root:       tree,
				Exec:       "/world",
				PathGrants: []PathGrant{{Path: hostDir, Target: "/execonly-anc/readable-child/new-stub", Access: ReadOnly}},
			}, "cannot be read for target staging", syscall.EACCES)

			// Unreadable 0111 Root itself when staging missing Target (even with real /proc and /dev present!).
			tree0111 := must(canonical(worldFixture(t)))
			for _, sub := range []string{"proc", "dev"} {
				if err := os.Mkdir(filepath.Join(tree0111, sub), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(tree0111, 0o111); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(tree0111, 0o755) })
			assertRefused(t, Spec{
				Root:       tree0111,
				Exec:       "/world",
				PathGrants: []PathGrant{{Path: hostDir, Target: "/new-stub", Access: ReadOnly}},
			}, "cannot be read for substrate staging", syscall.EACCES)
			// Unsearchable 0000 Root itself -> pre-clone EACCES when Lstat probes <Root>/proc.
			tree0000 := must(canonical(worldFixture(t)))
			if err := os.Chmod(tree0000, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(tree0000, 0o755) })
			assertRefused(t, Spec{
				Root: tree0000,
				Exec: "/world",
			}, "root /proc:", syscall.EACCES)
		}
	})

	t.Run("composed-world-exec-and-workdir-refusals", func(t *testing.T) {
		withHost(t, hostFacts{})
		tree := must(canonical(worldFixture(t)))
		srcHost := must(canonical(t.TempDir()))
		if err := os.MkdirAll(filepath.Join(srcHost, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/proc/self/exe", filepath.Join(srcHost, "exec-proc")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../proc/self/exe", filepath.Join(srcHost, "sub", "rel-exec-proc")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/proc/self", filepath.Join(srcHost, "wd-proc")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../dev/shm", filepath.Join(srcHost, "sub", "rel-wd-dev")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/loop-in-root", filepath.Join(srcHost, "loop-in-src")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/src/loop-in-src", filepath.Join(tree, "loop-in-root")); err != nil {
			t.Fatal(err)
		}

		fileHost := filepath.Join(must(canonical(t.TempDir())), "single")
		if err := os.WriteFile(fileHost, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		grants := []PathGrant{
			{Path: srcHost, Target: "/src", Access: ReadOnly},
			{Path: fileHost, Target: "/mnt/sub/file", Access: ReadOnly},
		}

		assertRefused(t, Spec{Root: tree, Exec: "/src/exec-proc", PathGrants: grants}, "overlaps Linux execution substrate /proc", 0)
		assertRefused(t, Spec{Root: tree, Exec: "/src/sub/rel-exec-proc", PathGrants: grants}, "overlaps Linux execution substrate /proc", 0)
		assertRefused(t, Spec{Root: tree, Exec: "/world", WorkDir: "/src/wd-proc", PathGrants: grants}, "lies beneath Linux execution substrate /proc", 0)
		assertRefused(t, Spec{Root: tree, Exec: "/world", WorkDir: "/src/sub/rel-wd-dev", PathGrants: grants}, "lies beneath Linux execution substrate /dev", 0)
		assertRefused(t, Spec{Root: tree, Exec: "/loop-in-root", PathGrants: grants}, "is not in the tree", syscall.ELOOP)
		assertRefused(t, Spec{Root: tree, Exec: "/mnt/sub/file/child", PathGrants: grants}, "is not in the tree", syscall.ENOTDIR)
		assertRefused(t, Spec{Root: tree, Exec: "/world", WorkDir: "/mnt/sub/file", PathGrants: grants}, "is not a directory in the tree", 0)
		assertRefused(t, Spec{Root: tree, Exec: "/src", PathGrants: grants}, "is a directory in the tree", 0)
		assertRefused(t, Spec{Root: tree, Exec: "/mnt/sub", PathGrants: grants}, "is a directory in the tree", 0)
	})

	t.Run("pairwise-overlap-matrix", func(t *testing.T) {
		withHost(t, hostFacts{})
		d1 := must(canonical(t.TempDir()))
		d2 := must(canonical(t.TempDir()))
		rt := must(canonical(t.TempDir()))
		rtChild := filepath.Join(rt, "child")
		if err := os.Mkdir(rtChild, 0o755); err != nil {
			t.Fatal(err)
		}
		tree := must(canonical(worldFixture(t, d2, rt)))

		overlapCases := []struct {
			name   string
			grants []PathGrant
			rtDir  string
		}{
			{
				name:   "target equals target (both missing)",
				grants: []PathGrant{{Path: d1, Target: "/mnt"}, {Path: d2, Target: "/mnt"}},
			},
			{
				name:   "target parent of target",
				grants: []PathGrant{{Path: d1, Target: "/mnt"}, {Path: d2, Target: "/mnt/sub"}},
			},
			{
				name:   "target child of target",
				grants: []PathGrant{{Path: d1, Target: "/mnt/sub"}, {Path: d2, Target: "/mnt"}},
			},
			{
				name:   "target equals default-target grant",
				grants: []PathGrant{{Path: d1, Target: d2}, {Path: d2}},
			},
			{
				name:   "target parent of default-target grant",
				grants: []PathGrant{{Path: d1, Target: filepath.Dir(d2)}, {Path: d2}},
			},
			{
				name:   "target child of default-target grant",
				grants: []PathGrant{{Path: d2}, {Path: d1, Target: filepath.Join(d2, "sub")}},
			},
			{
				name:   "target equals RuntimeDir",
				grants: []PathGrant{{Path: d1, Target: rt}},
				rtDir:  rt,
			},
			{
				name:   "target parent of RuntimeDir",
				grants: []PathGrant{{Path: d1, Target: filepath.Dir(rt)}},
				rtDir:  rt,
			},
			{
				name:   "target child of RuntimeDir",
				grants: []PathGrant{{Path: d1, Target: rtChild}},
				rtDir:  rt,
			},
			{
				name:   "duplicate host Path with distinct Targets",
				grants: []PathGrant{{Path: d1, Target: "/one", Access: ReadOnly}, {Path: d1, Target: "/two", Access: ReadWrite}},
			},
		}
		for _, tc := range overlapCases {
			t.Run(tc.name, func(t *testing.T) {
				assertRefused(t, Spec{
					Root:       tree,
					Exec:       "/world",
					PathGrants: tc.grants,
					RuntimeDir: tc.rtDir,
				}, "overlap", 0)
			})
		}
	})
}

const targetAliasChildEnv = "SANDBOX_TEST_TARGET_ALIAS_CHILD"

// TestTargetedGrantBindMountAliasOverlap verifies inside a private mount
// namespace that bind-mount aliases inside Root are caught against both
// existing and missing PathGrant.Targets (in both grant orders), while
// disjoint sibling missing children remain deliverable.
func TestTargetedGrantBindMountAliasOverlap(t *testing.T) {
	if os.Getenv(targetAliasChildEnv) != "1" {
		requireTree(t)
		requireUserns(t)
		childArgs := []string{"-test.run=^TestTargetedGrantBindMountAliasOverlap$"}
		for _, a := range os.Args[1:] {
			if strings.HasPrefix(a, "-test.gocoverdir=") {
				childArgs = append(childArgs, a)
			}
		}
		cmd := exec.Command(os.Args[0], childArgs...)
		cmd.Env = append(os.Environ(), targetAliasChildEnv+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("namespaced child failed: %v\n%s", err, out)
		}
		return
	}

	if err := nslinux.PrivatizeMounts(); err != nil {
		t.Fatalf("PrivatizeMounts: %v", err)
	}
	tree := must(canonical(t.TempDir()))
	for _, d := range []string{
		filepath.Join(tree, "real", "sub"),
		filepath.Join(tree, "alias"),
		filepath.Join(tree, "sub-alias"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tree, "payload"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(filepath.Join(tree, "real"), filepath.Join(tree, "alias"), "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind real -> alias: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(filepath.Join(tree, "alias"), 0) })
	if err := syscall.Mount(filepath.Join(tree, "real", "sub"), filepath.Join(tree, "sub-alias"), "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind real/sub -> sub-alias: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(filepath.Join(tree, "sub-alias"), 0) })

	g1 := must(canonical(t.TempDir()))
	g2 := must(canonical(t.TempDir()))
	nop := func(string) error { return nil }

	for _, tc := range []struct {
		name   string
		grants []PathGrant
	}{
		{
			name:   "existing real vs existing alias",
			grants: []PathGrant{{Path: g1, Target: "/real"}, {Path: g2, Target: "/alias"}},
		},
		{
			name:   "existing real vs missing child under alias",
			grants: []PathGrant{{Path: g1, Target: "/real"}, {Path: g2, Target: "/alias/missing-child"}},
		},
		{
			name:   "missing child under alias vs existing real (reverse order)",
			grants: []PathGrant{{Path: g1, Target: "/alias/missing-child"}, {Path: g2, Target: "/real"}},
		},
		{
			name:   "existing real holds sub-alias ancestor of missing child",
			grants: []PathGrant{{Path: g1, Target: "/real"}, {Path: g2, Target: "/sub-alias/missing-child"}},
		},
		{
			name:   "missing child under sub-alias vs existing real (reverse order)",
			grants: []PathGrant{{Path: g1, Target: "/sub-alias/missing-child"}, {Path: g2, Target: "/real"}},
		},
		{
			name:   "both missing with identical relative suffix under bind-aliased ancestors",
			grants: []PathGrant{{Path: g1, Target: "/real/same"}, {Path: g2, Target: "/alias/same"}},
		},
		{
			name:   "both missing with nested relative suffix under bind-aliased ancestors",
			grants: []PathGrant{{Path: g1, Target: "/real/same"}, {Path: g2, Target: "/alias/same/deep"}},
		},
		{
			name:   "both missing with nested relative suffix under bind-aliased ancestors (reverse order)",
			grants: []PathGrant{{Path: g1, Target: "/real/same/deep"}, {Path: g2, Target: "/alias/same"}},
		},
	} {
		_, err := resolveTree(Spec{Exec: "/payload", Root: tree, PathGrants: tc.grants}, nop)
		if !errors.Is(err, ErrUndeliverable) || !strings.Contains(err.Error(), "overlap in the tree") {
			t.Fatalf("%s: resolveTree = %v, want ErrUndeliverable overlap in the tree", tc.name, err)
		}
	}

	// Positive control: distinct missing children under /real and /alias do not overlap.
	if _, err := resolveTree(Spec{
		Exec: "/payload",
		Root: tree,
		PathGrants: []PathGrant{
			{Path: g1, Target: "/real/child-a"},
			{Path: g2, Target: "/alias/child-b"},
		},
	}, nop); err != nil {
		t.Fatalf("distinct missing children under bind-aliased ancestors: %v, want nil", err)
	}
}

const composeWorldChildEnv = "SANDBOX_TEST_COMPOSEWORLD_CHILD"

func TestComposeWorldPinnedBindsAndRaceClassification(t *testing.T) {
	mode := os.Getenv(composeWorldChildEnv)
	if mode == "rooted" {
		if err := nslinux.PrivatizeMounts(); err != nil {
			t.Fatalf("PrivatizeMounts: %v", err)
		}
		root := os.Getenv("SANDBOX_TEST_CW_ROOT")
		roSrc := os.Getenv("SANDBOX_TEST_CW_RO")
		rwSrc := os.Getenv("SANDBOX_TEST_CW_RW")
		coverDir := os.Getenv("SANDBOX_TEST_CW_COVERDIR")
		cfg := initConfig{
			Root:      root,
			StageRoot: true,
			StageTargets: []nslinux.StageTarget{
				{Rel: "ro_grant", Dir: true},
				{Rel: "rw_grant", Dir: true},
			},
			Binds: []bind{
				{Source: roSrc, Host: roSrc, Target: filepath.Join(root, "ro_grant"), ReadOnly: true},
				{Source: rwSrc, Host: rwSrc, Target: filepath.Join(root, "rw_grant"), ReadOnly: false},
			},
		}
		if coverDir != "" {
			cfg.StageTargets = append(cfg.StageTargets, nslinux.StageTarget{Rel: strings.TrimPrefix(coverDir, "/"), Dir: true})
			cfg.Binds = append(cfg.Binds, bind{Source: coverDir, Host: coverDir, Target: filepath.Join(root, coverDir), ReadOnly: false})
		}
		if err := composeWorld(cfg); err != nil {
			t.Fatalf("composeWorld(rooted): %v", err)
		}
		if err := os.WriteFile("/ro_grant/blocked", []byte("x"), 0o644); !errors.Is(err, syscall.EROFS) {
			t.Fatalf("write to /ro_grant = %v, want EROFS", err)
		}
		if err := os.WriteFile("/rw_grant/ok", []byte("rooted-ok"), 0o644); err != nil {
			t.Fatalf("write to /rw_grant: %v", err)
		}
		return
	}
	if mode == "rootless" {
		if err := nslinux.PrivatizeMounts(); err != nil {
			t.Fatalf("PrivatizeMounts: %v", err)
		}
		roSrc := os.Getenv("SANDBOX_TEST_CW_RO")
		rwSrc := os.Getenv("SANDBOX_TEST_CW_RW")
		coverDir := os.Getenv("SANDBOX_TEST_CW_COVERDIR")
		cfg := initConfig{
			Binds: []bind{
				{Source: roSrc, Host: roSrc, Target: roSrc, ReadOnly: true},
				{Source: rwSrc, Host: rwSrc, Target: rwSrc, ReadOnly: false},
			},
		}
		if coverDir != "" {
			cfg.Binds = append(cfg.Binds, bind{Source: coverDir, Host: coverDir, Target: coverDir, ReadOnly: false})
		}
		if err := composeWorld(cfg); err != nil {
			t.Fatalf("composeWorld(rootless): %v", err)
		}
		if err := os.WriteFile(filepath.Join(roSrc, "blocked"), []byte("x"), 0o644); !errors.Is(err, syscall.EROFS) {
			t.Fatalf("write to rootless roSrc = %v, want EROFS", err)
		}
		if err := os.WriteFile(filepath.Join(rwSrc, "ok"), []byte("rootless-ok"), 0o644); err != nil {
			t.Fatalf("write to rootless rwSrc: %v", err)
		}
		return
	}

	base := must(canonical(t.TempDir()))
	realRoot := filepath.Join(base, "root")
	realTarget := filepath.Join(realRoot, "target")
	realSrc := filepath.Join(base, "src")
	hostCanary := filepath.Join(base, "canary")
	for _, d := range []string{realTarget, realSrc, hostCanary} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	linkPath := filepath.Join(base, "link")
	if err := os.Symlink(hostCanary, linkPath); err != nil {
		t.Fatal(err)
	}
	linkTarget := filepath.Join(realRoot, "link-target")
	if err := os.Symlink(hostCanary, linkTarget); err != nil {
		t.Fatal(err)
	}

	// Race / vanished errors across all 4 composeWorld bind/stage sites map to intentError.
	for _, tc := range []struct {
		name      string
		cfg       initConfig
		wantErrno syscall.Errno
	}{
		{
			name: "rootless ReadOnly vanished source",
			cfg: initConfig{
				Binds: []bind{{Source: filepath.Join(base, "missing"), Target: filepath.Join(base, "missing"), ReadOnly: true}},
			},
			wantErrno: syscall.ENOENT,
		},
		{
			name: "rootless ReadWrite symlink-swapped target",
			cfg: initConfig{
				Binds: []bind{{Source: realSrc, Host: realSrc, Target: linkPath, ReadOnly: false}},
			},
			wantErrno: syscall.ELOOP,
		},
		{
			name: "rooted StageRoot symlink-swapped root",
			cfg: initConfig{
				Root:      linkPath,
				StageRoot: true,
			},
			wantErrno: syscall.ELOOP,
		},
		{
			name: "rooted bind symlink-swapped target",
			cfg: initConfig{
				Root:  realRoot,
				Binds: []bind{{Source: realSrc, Host: realSrc, Target: linkTarget}},
			},
			wantErrno: syscall.ELOOP,
		},
	} {
		err := composeWorld(tc.cfg)
		var ie intentError
		if !errors.As(err, &ie) || !errors.Is(err, tc.wantErrno) {
			t.Fatalf("%s: composeWorld = %T (%v), want intentError wrapping %v", tc.name, err, err, tc.wantErrno)
		}
	}

	if os.Geteuid() != 0 {
		// Mechanism failures (EPERM without CAP_SYS_ADMIN) are NOT wrapped in intentError.
		for _, tc := range []struct {
			name string
			cfg  initConfig
		}{
			{
				name: "rootless ReadWrite unprivileged mount",
				cfg:  initConfig{Binds: []bind{{Source: realSrc, Host: realSrc, Target: realTarget}}},
			},
			{
				name: "rooted StageRoot unprivileged tmpfs",
				cfg:  initConfig{Root: realRoot, StageRoot: true},
			},
			{
				name: "rooted bind unprivileged mount",
				cfg:  initConfig{Root: realRoot, Binds: []bind{{Source: realSrc, Host: realSrc, Target: realTarget}}},
			},
		} {
			err := composeWorld(tc.cfg)
			var ie intentError
			if errors.As(err, &ie) || !errors.Is(err, syscall.EPERM) {
				t.Fatalf("%s: composeWorld = %T (%v), want raw EPERM (not intentError)", tc.name, err, err)
			}
		}
	}

	requireUserns(t)
	coverDir := os.Getenv("GOCOVERDIR")
	hasCoverFlag := false
	for _, a := range os.Args[1:] {
		if v, ok := strings.CutPrefix(a, "-test.gocoverdir="); ok && v != "" {
			coverDir = v
			hasCoverFlag = true
		}
	}
	if coverDir != "" {
		coverDir = must(canonical(coverDir))
	}

	for _, subMode := range []string{"rooted", "rootless"} {
		t.Run(subMode, func(t *testing.T) {
			rootDir := must(canonical(t.TempDir()))
			roDir := must(canonical(t.TempDir()))
			rwDir := must(canonical(t.TempDir()))
			childArgs := []string{"-test.run=^TestComposeWorldPinnedBindsAndRaceClassification$"}
			if coverDir != "" && hasCoverFlag {
				childArgs = append(childArgs, "-test.gocoverdir="+coverDir)
			}
			cmd := exec.Command(os.Args[0], childArgs...)
			cmd.Env = append(os.Environ(),
				composeWorldChildEnv+"="+subMode,
				"SANDBOX_TEST_CW_ROOT="+rootDir,
				"SANDBOX_TEST_CW_RO="+roDir,
				"SANDBOX_TEST_CW_RW="+rwDir,
				"SANDBOX_TEST_CW_COVERDIR="+coverDir,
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
				t.Fatalf("composeWorld(%s) child failed: %v\n%s", subMode, err, out)
			}
			want := subMode + "-ok"
			if got, err := os.ReadFile(filepath.Join(rwDir, "ok")); err != nil || string(got) != want {
				t.Fatalf("composeWorld(%s) rwDir/ok = %q, %v; want %q", subMode, got, err, want)
			}
		})
	}
}
