package tests

import (
	"errors"
	"io"
	stdos "os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
	"github.com/owasp-untrust/boxed_path_go/os"
)

func TestFileLifecycle(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			sb := f.SB

			dir := sb.Join(sb.Root(), "a", "b")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("MkdirAll() error = %v", err)
			}
			if err := os.Mkdir(sb.Join("a", "c"), 0o755); err != nil {
				t.Fatalf("Mkdir() error = %v", err)
			}

			file := sb.Join(dir, "f.txt")
			if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Stat() before create error = %v, want %v", err, os.ErrNotExist)
			}
			if err := os.WriteFile(file, []byte("hello"), 0o644); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != "hello" {
				t.Fatalf("ReadFile() = %q, %v", data, err)
			}
			if info, err := os.Stat(file); err != nil || info.Size() != 5 {
				t.Fatalf("Stat() = %v, %v; want size 5", info, err)
			}
			if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
				t.Fatalf("Lstat() = %v, %v; want a regular file", info, err)
			}

			renamed := sb.Join("a", "g.txt")
			if err := os.Rename(file, renamed); err != nil {
				t.Fatalf("Rename() error = %v", err)
			}
			if _, err := os.Stat(file); !os.IsNotExist(err) {
				t.Fatalf("old name still exists after Rename: %v", err)
			}

			entries, err := os.ReadDir(sb.Join("a"))
			if err != nil {
				t.Fatalf("ReadDir() error = %v", err)
			}
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			if want := []string{"b", "c", "g.txt"}; !slices.Equal(names, want) {
				t.Fatalf("ReadDir() = %q, want %q", names, want)
			}

			if err := os.Remove(renamed); err != nil {
				t.Fatalf("Remove() error = %v", err)
			}
			if err := os.RemoveAll(sb.Join("a")); err != nil {
				t.Fatalf("RemoveAll() error = %v", err)
			}
			if _, err := stdos.Stat(f.In("a")); !stdos.IsNotExist(err) {
				t.Fatalf("directory survived RemoveAll: %v", err)
			}
		})
	}
}

func TestOpenCreateOpenFile(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			p := f.SB.Join("log.txt")

			w, err := os.Create(p)
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}
			if _, err := io.WriteString(w, "one\n"); err != nil {
				t.Fatal(err)
			}
			w.Close()

			a, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatalf("OpenFile() error = %v", err)
			}
			io.WriteString(a, "two\n")
			a.Close()

			r, err := os.Open(p)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			defer r.Close()
			if data, _ := io.ReadAll(r); string(data) != "one\ntwo\n" {
				t.Fatalf("content = %q", data)
			}
		})
	}
}

func TestChmod(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows supports only the read-only bit")
	}
	f := testutil.NewFixture(t)
	if err := os.Chmod(f.SB.Join("data", "safe.txt"), 0o600); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	if info, _ := stdos.Stat(f.In("data/safe.txt")); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestChtimes(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			when := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
			if err := os.Chtimes(f.SB.Join("data", "safe.txt"), when, when); err != nil {
				t.Fatalf("Chtimes() error = %v", err)
			}
			info, err := stdos.Stat(f.In("data/safe.txt"))
			if err != nil || !info.ModTime().Equal(when) {
				t.Fatalf("ModTime() = %v, %v; want %v", info.ModTime(), err, when)
			}
		})
	}
}

func TestRootCannotBeRemovedOrRenamed(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			root := f.SB.Root()

			testutil.WantErr(t, os.Remove(root), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, os.RemoveAll(root), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, os.RemoveAll(f.SB.Join("data", "..")), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, os.Rename(root, f.SB.Join("x")), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, os.Rename(f.SB.Join("data"), root), boxedpath.ErrSandboxRoot)

			if _, err := stdos.Stat(filepath.Join(f.Root, "data", "safe.txt")); err != nil {
				t.Fatalf("sandbox contents damaged: %v", err)
			}
		})
	}
}

func TestRenameAcrossSandboxesIsRejected(t *testing.T) {
	a, b := testutil.NewFixture(t), testutil.NewFixture(t)
	err := os.Rename(a.SB.Join("data", "safe.txt"), b.SB.Join("stolen.txt"))
	testutil.WantErr(t, err, boxedpath.ErrCrossSandbox)

	err = os.Rename(a.SB.Join("data", "safe.txt"), boxedpath.Path{})
	testutil.WantErr(t, err, boxedpath.ErrInvalidPath)
	err = os.Rename(a.SB.Join("data", "safe.txt"), a.SB.Join("../x"))
	testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)

	if _, err := stdos.Stat(a.In("data/safe.txt")); err != nil {
		t.Fatalf("source file moved: %v", err)
	}
}

// TestEveryOperationReportsRecordedError checks that no file operation
// touches the file system for an invalid Path.
func TestEveryOperationReportsRecordedError(t *testing.T) {
	f := testutil.NewFixture(t)
	valid := f.SB.Join("data", "safe.txt")
	when := time.Now()

	ops := map[string]func(p boxedpath.Path) error{
		"Open":      func(p boxedpath.Path) error { _, err := os.Open(p); return err },
		"Create":    func(p boxedpath.Path) error { _, err := os.Create(p); return err },
		"OpenFile":  func(p boxedpath.Path) error { _, err := os.OpenFile(p, os.O_RDONLY, 0); return err },
		"ReadFile":  func(p boxedpath.Path) error { _, err := os.ReadFile(p); return err },
		"WriteFile": func(p boxedpath.Path) error { return os.WriteFile(p, nil, 0o644) },
		"Stat":      func(p boxedpath.Path) error { _, err := os.Stat(p); return err },
		"Lstat":     func(p boxedpath.Path) error { _, err := os.Lstat(p); return err },
		"Mkdir":     func(p boxedpath.Path) error { return os.Mkdir(p, 0o755) },
		"MkdirAll":  func(p boxedpath.Path) error { return os.MkdirAll(p, 0o755) },
		"ReadDir":   func(p boxedpath.Path) error { _, err := os.ReadDir(p); return err },
		"Chmod":     func(p boxedpath.Path) error { return os.Chmod(p, 0o644) },
		"Chtimes":   func(p boxedpath.Path) error { return os.Chtimes(p, when, when) },
		"Remove":    func(p boxedpath.Path) error { return os.Remove(p) },
		"RemoveAll": func(p boxedpath.Path) error { return os.RemoveAll(p) },
		"Rename":    func(p boxedpath.Path) error { return os.Rename(p, valid) },
	}
	inputs := map[string]struct {
		path boxedpath.Path
		want error
	}{
		"escaping": {f.SB.Join("../outside/secret.txt"), boxedpath.ErrEscapesSandbox},
		"invalid":  {f.SB.Join("data", "x\x00"), boxedpath.ErrInvalidPath},
		"zero":     {boxedpath.Path{}, boxedpath.ErrInvalidPath},
	}
	for name, op := range ops {
		for kind, in := range inputs {
			t.Run(name+"/"+kind, func(t *testing.T) {
				testutil.WantErr(t, op(in.path), in.want)
			})
		}
	}
	if data, _ := stdos.ReadFile(filepath.Join(f.Outside, "secret.txt")); string(data) != "secret" {
		t.Fatalf("outside file modified: %q", data)
	}
	if _, err := stdos.Stat(f.In("data/safe.txt")); err != nil {
		t.Fatalf("valid rename target damaged: %v", err)
	}
}

func TestReexportsAreTheStandardValues(t *testing.T) {
	if os.ErrNotExist != stdos.ErrNotExist || os.ErrClosed != stdos.ErrClosed {
		t.Error("error values differ from package os")
	}
	if os.Stdout != stdos.Stdout || os.O_CREATE != stdos.O_CREATE || os.ModePerm != stdos.ModePerm {
		t.Error("re-exported values differ from package os")
	}
	t.Setenv("BOXEDPATH_TEST_ENV", "v")
	if v, ok := os.LookupEnv("BOXEDPATH_TEST_ENV"); !ok || v != "v" || os.Getenv("BOXEDPATH_TEST_ENV") != "v" {
		t.Error("environment access differs from package os")
	}
	_, err := os.ReadFile(boxedpath.Path{})
	if os.IsNotExist(err) || os.IsExist(err) || os.IsPermission(err) {
		t.Error("an invalid Path is misreported as a file system error")
	}
}
