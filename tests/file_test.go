package tests

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
)

// policies lists every policy; file operations must behave alike under all
// of them when no links are involved.
var policies = []boxedpath.SymlinkPolicy{boxedpath.Disallow, boxedpath.UncheckedSymlinks}

func TestFileLifecycle(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))

			dir := testutil.MustJoin(t, f.SB, "a", "b")
			if err := dir.MkdirAll(0o755); err != nil {
				t.Fatalf("MkdirAll() error = %v", err)
			}
			if err := testutil.MustJoin(t, f.SB, "a", "c").Mkdir(0o755); err != nil {
				t.Fatalf("Mkdir() error = %v", err)
			}

			file, err := dir.Join("f.txt")
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := file.Exists(); ok || err != nil {
				t.Fatalf("Exists() before create = %v, %v; want false, nil", ok, err)
			}
			if err := file.WriteFile([]byte("hello"), 0o644); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if ok, err := file.Exists(); !ok || err != nil {
				t.Fatalf("Exists() after create = %v, %v; want true, nil", ok, err)
			}
			if data, err := file.ReadFile(); err != nil || string(data) != "hello" {
				t.Fatalf("ReadFile() = %q, %v", data, err)
			}
			if info, err := file.Stat(); err != nil || info.Size() != 5 {
				t.Fatalf("Stat() = %v, %v; want size 5", info, err)
			}
			if info, err := file.Lstat(); err != nil || !info.Mode().IsRegular() {
				t.Fatalf("Lstat() = %v, %v; want a regular file", info, err)
			}

			renamed := testutil.MustJoin(t, f.SB, "a", "g.txt")
			if err := file.Rename(renamed); err != nil {
				t.Fatalf("Rename() error = %v", err)
			}
			if ok, _ := file.Exists(); ok {
				t.Fatal("old name still exists after Rename")
			}

			entries, err := testutil.MustJoin(t, f.SB, "a").ReadDir()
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

			if err := renamed.Remove(); err != nil {
				t.Fatalf("Remove() error = %v", err)
			}
			if err := testutil.MustJoin(t, f.SB, "a").RemoveAll(); err != nil {
				t.Fatalf("RemoveAll() error = %v", err)
			}
			if _, err := os.Stat(f.In("a")); !os.IsNotExist(err) {
				t.Fatalf("directory survived RemoveAll: %v", err)
			}
		})
	}
}

func TestOpenCreateOpenFile(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			p := testutil.MustJoin(t, f.SB, "log.txt")

			w, err := p.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}
			if _, err := io.WriteString(w, "one\n"); err != nil {
				t.Fatal(err)
			}
			w.Close()

			a, err := p.OpenFile(os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatalf("OpenFile() error = %v", err)
			}
			io.WriteString(a, "two\n")
			a.Close()

			r, err := p.Open()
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
	p := testutil.MustJoin(t, f.SB, "data", "safe.txt")
	if err := p.Chmod(0o600); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	if info, _ := os.Stat(f.In("data/safe.txt")); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestRootCannotBeRemovedOrRenamed(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			root := f.SB.Root()
			other := testutil.MustJoin(t, f.SB, "x")

			testutil.WantErr(t, root.Remove(), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, root.RemoveAll(), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, root.Rename(other), boxedpath.ErrSandboxRoot)
			testutil.WantErr(t, testutil.MustJoin(t, f.SB, "data").Rename(root), boxedpath.ErrSandboxRoot)

			if _, err := os.Stat(filepath.Join(f.Root, "data", "safe.txt")); err != nil {
				t.Fatalf("sandbox contents damaged: %v", err)
			}
		})
	}
}

func TestRenameAcrossSandboxesIsRejected(t *testing.T) {
	a, b := testutil.NewFixture(t), testutil.NewFixture(t)
	err := testutil.MustJoin(t, a.SB, "data", "safe.txt").Rename(testutil.MustJoin(t, b.SB, "stolen.txt"))
	testutil.WantErr(t, err, boxedpath.ErrInvalidPath)
}

func TestExistsReportsValidationErrors(t *testing.T) {
	f := testutil.NewFixture(t)
	p := testutil.MustJoin(t, f.SB, "data")
	if err := os.RemoveAll(f.In("data")); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, f.Outside, f.In("data"))

	ok, err := p.Exists()
	if ok {
		t.Fatal("Exists() = true for a path that now escapes")
	}
	testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
}
