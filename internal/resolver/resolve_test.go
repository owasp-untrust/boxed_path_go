package resolver_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/owasp-untrust/boxed_path_go/internal/resolver"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
)

// newResolver returns a Resolver for a fresh root containing dir/file.
func newResolver(t *testing.T, maxLinks int) (*resolver.Resolver, string) {
	t.Helper()
	root := testutil.RealPath(t, t.TempDir())
	testutil.MustMkdirAll(t, filepath.Join(root, "dir"))
	testutil.MustWriteFile(t, filepath.Join(root, "dir", "file"), "x")
	return &resolver.Resolver{RealRoot: root, AbsRoot: root, MaxLinkFollows: maxLinks}, root
}

func TestResolveWithoutLinks(t *testing.T) {
	r, _ := newResolver(t, 40)

	tests := []struct{ in, want string }{
		{".", "."},
		{"dir", "dir"},
		{filepath.Join("dir", "file"), filepath.Join("dir", "file")},
		{filepath.Join("dir", "missing", "deeper"), filepath.Join("dir", "missing", "deeper")},
		{filepath.Join("dir", "file", "beneath-a-file"), filepath.Join("dir", "file", "beneath-a-file")},
	}
	for _, tt := range tests {
		got, err := r.Resolve(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("Resolve(%q) = %q, %v; want %q, nil", tt.in, got, err, tt.want)
		}
	}
	if _, err := r.Resolve(".."); !errors.Is(err, resolver.ErrEscapesSandbox) {
		t.Errorf("Resolve(..) error = %v, want %v", err, resolver.ErrEscapesSandbox)
	}
}

func TestResolveFollowsLinks(t *testing.T) {
	r, root := newResolver(t, 40)
	testutil.Symlink(t, "dir", filepath.Join(root, "rel"))
	testutil.Symlink(t, filepath.Join(root, "dir"), filepath.Join(root, "abs"))
	testutil.Symlink(t, filepath.Join("..", "dir", "file"), filepath.Join(root, "dir", "up"))

	tests := []struct{ in, want string }{
		{filepath.Join("rel", "file"), filepath.Join("dir", "file")},
		{filepath.Join("abs", "file"), filepath.Join("dir", "file")},
		{filepath.Join("dir", "up"), filepath.Join("dir", "file")},
	}
	for _, tt := range tests {
		got, err := r.Resolve(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("Resolve(%q) = %q, %v; want %q, nil", tt.in, got, err, tt.want)
		}
	}
}

func TestResolveParentKeepsFinalLink(t *testing.T) {
	r, root := newResolver(t, 40)
	testutil.Symlink(t, "dir", filepath.Join(root, "dirlink"))
	testutil.Symlink(t, "file", filepath.Join(root, "dir", "filelink"))

	in := filepath.Join("dirlink", "filelink")
	got, err := r.ResolveParent(in)
	if want := filepath.Join("dir", "filelink"); err != nil || got != want {
		t.Errorf("ResolveParent(%q) = %q, %v; want %q, nil", in, got, err, want)
	}
}

func TestResolveRejectsEscapes(t *testing.T) {
	r, root := newResolver(t, 40)
	outside := testutil.RealPath(t, t.TempDir())
	testutil.Symlink(t, outside, filepath.Join(root, "abs"))
	testutil.Symlink(t, filepath.Join("..", ".."), filepath.Join(root, "dir", "up2"))

	for _, in := range []string{"abs", filepath.Join("dir", "up2", "x")} {
		if _, err := r.Resolve(in); !errors.Is(err, resolver.ErrEscapesSandbox) {
			t.Errorf("Resolve(%q) error = %v, want %v", in, err, resolver.ErrEscapesSandbox)
		}
	}
}

func TestResolveLinkLimit(t *testing.T) {
	r, root := newResolver(t, 1)
	testutil.Symlink(t, "dir", filepath.Join(root, "one"))
	testutil.Symlink(t, "one", filepath.Join(root, "two"))

	if _, err := r.Resolve("one"); err != nil {
		t.Errorf("Resolve(one) error = %v", err)
	}
	if _, err := r.Resolve("two"); !errors.Is(err, resolver.ErrSymlinkLimit) {
		t.Errorf("Resolve(two) error = %v, want %v", err, resolver.ErrSymlinkLimit)
	}
}

func TestIsNotExist(t *testing.T) {
	_, err := os.Stat(filepath.Join(t.TempDir(), "missing"))
	if !resolver.IsNotExist(err) {
		t.Errorf("IsNotExist(%v) = false", err)
	}
	if resolver.IsNotExist(errors.New("other")) {
		t.Error("IsNotExist(other) = true")
	}
}
