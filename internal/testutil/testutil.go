// Package testutil provides fixtures and assertions shared by the boxedpath
// test suites. It is imported only from tests.
package testutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
)

// Fixture is a sandbox together with a sibling directory outside it.
type Fixture struct {
	SB      *boxedpath.Sandbox
	Root    string // physical sandbox root
	Outside string // physical directory outside the sandbox
}

// NewFixture creates a sandbox containing data/safe.txt ("safe") and an
// outside directory containing secret.txt ("secret"). The sandbox is closed
// when the test ends.
func NewFixture(t testing.TB, opts ...boxedpath.Option) *Fixture {
	t.Helper()

	base := RealPath(t, t.TempDir())
	f := &Fixture{
		Root:    filepath.Join(base, "sandbox"),
		Outside: filepath.Join(base, "outside"),
	}
	MustMkdirAll(t, filepath.Join(f.Root, "data"))
	MustMkdirAll(t, f.Outside)
	MustWriteFile(t, filepath.Join(f.Root, "data", "safe.txt"), "safe")
	MustWriteFile(t, filepath.Join(f.Outside, "secret.txt"), "secret")

	sb, err := boxedpath.New(f.Root, opts...)
	if err != nil {
		t.Fatalf("New(%q) error = %v", f.Root, err)
	}
	t.Cleanup(func() {
		if err := sb.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	f.SB = sb
	return f
}

// In returns the host path of the slash-separated, sandbox-relative path
// rel.
func (f *Fixture) In(rel string) string {
	return filepath.Join(f.Root, filepath.FromSlash(rel))
}

// Symlink creates a symbolic link, skipping the test if the platform or the
// current user cannot create one (for example unprivileged Windows).
func Symlink(t testing.TB, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if errors.Is(err, errors.ErrUnsupported) || isPrivilegeError(err) {
			t.Skipf("cannot create symbolic links here: %v", err)
		}
		t.Fatalf("Symlink(%q, %q) error = %v", target, link, err)
	}
}

// RealPath resolves symbolic links in p. Temporary directories are reached
// through links on some systems, such as /var -> /private/var on macOS.
func RealPath(t testing.TB, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q) error = %v", p, err)
	}
	return r
}

// MustMkdirAll creates dir and its parents, failing the test on error.
func MustMkdirAll(t testing.TB, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", dir, err)
	}
}

// MustWriteFile writes content to name, failing the test on error.
func MustWriteFile(t testing.TB, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", name, err)
	}
}

// MustJoin joins elem onto the sandbox root, failing the test on error.
func MustJoin(t testing.TB, sb *boxedpath.Sandbox, elem ...string) boxedpath.Path {
	t.Helper()
	p, err := sb.Join(elem...)
	if err != nil {
		t.Fatalf("Join(%q) error = %v", elem, err)
	}
	return p
}

// WantErr fails the test unless err wraps target and is a *boxedpath.Error.
func WantErr(t testing.TB, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, want %v", err, target)
	}
	if _, ok := errors.AsType[*boxedpath.Error](err); !ok {
		t.Fatalf("error %v (%T) is not a *boxedpath.Error", err, err)
	}
}
