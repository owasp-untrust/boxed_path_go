package tests

import (
	"io/fs"
	stdos "os"
	"path/filepath"
	"strconv"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/core"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
	"github.com/owasp-untrust/boxed_path_go/os"
)

func TestSymlinkEscapesAreRejectedAtUse(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t testing.TB, f *testutil.Fixture)
		elem  string
	}{
		{
			name: "file link to outside",
			setup: func(t testing.TB, f *testutil.Fixture) {
				testutil.Symlink(t, filepath.Join(f.Outside, "secret.txt"), f.In("evil"))
			},
			elem: "evil",
		},
		{
			name:  "directory link to outside",
			setup: func(t testing.TB, f *testutil.Fixture) { testutil.Symlink(t, f.Outside, f.In("evil")) },
			elem:  "evil/secret.txt",
		},
		{
			name: "relative link climbing out",
			setup: func(t testing.TB, f *testutil.Fixture) {
				testutil.Symlink(t, filepath.FromSlash("../../outside"), f.In("data/evil"))
			},
			elem: "data/evil/secret.txt",
		},
		{
			name: "nested links",
			setup: func(t testing.TB, f *testutil.Fixture) {
				// link_a -> safe_dir/link_b -> ../../outside
				testutil.MustMkdirAll(t, f.In("safe_dir"))
				testutil.Symlink(t, filepath.FromSlash("../../outside"), f.In("safe_dir/link_b"))
				testutil.Symlink(t, f.In("safe_dir/link_b"), f.In("link_a"))
			},
			elem: "link_a/secret.txt",
		},
		{
			name: "dot-dot after a link is physical",
			setup: func(t testing.TB, f *testutil.Fixture) {
				// deep -> data/sub, and deep/../../outside climbs from data/sub.
				testutil.MustMkdirAll(t, f.In("data/sub"))
				testutil.Symlink(t, filepath.FromSlash("data/sub"), f.In("deep"))
				testutil.Symlink(t, filepath.FromSlash("deep/../../../outside"), f.In("trick"))
			},
			elem: "trick/secret.txt",
		},
		{
			name: "dangling link to outside",
			setup: func(t testing.TB, f *testutil.Fixture) {
				testutil.Symlink(t, filepath.Join(f.Outside, "new.txt"), f.In("plant"))
			},
			elem: "plant",
		},
		{
			name: "absolute target through prefix confusion",
			setup: func(t testing.TB, f *testutil.Fixture) {
				testutil.MustMkdirAll(t, f.Root+"_evil")
				testutil.Symlink(t, f.Root+"_evil", f.In("evil"))
			},
			elem: "evil",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := testutil.NewFixture(t)
			tt.setup(t, f)

			p := f.SB.Join(f.SB.Root(), tt.elem)
			if err := p.Err(); err != nil {
				t.Fatalf("Err() = %v; links must be checked at use, not when joining", err)
			}

			_, err := os.ReadFile(p)
			testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
			_, err = os.Stat(p)
			testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
			testutil.WantErr(t, os.WriteFile(p, []byte("pwned"), 0o644), boxedpath.ErrEscapesSandbox)
			testutil.WantErr(t, os.MkdirAll(f.SB.Join(p, "sub"), 0o755), boxedpath.ErrEscapesSandbox)

			if _, err := stdos.Stat(filepath.Join(f.Outside, "new.txt")); err == nil {
				t.Fatal("a file was created outside the sandbox")
			}
			if data, _ := stdos.ReadFile(filepath.Join(f.Outside, "secret.txt")); string(data) != "secret" {
				t.Fatalf("outside file modified: %q", data)
			}
		})
	}
}

func TestSymlinksInsideAreFollowed(t *testing.T) {
	tests := []struct {
		name   string
		target func(f *testutil.Fixture) string
	}{
		{"relative", func(*testutil.Fixture) string { return filepath.FromSlash("data/safe.txt") }},
		// os.Root alone refuses absolute links; the package resolves them
		// itself and must accept one that stays inside.
		{"absolute", func(f *testutil.Fixture) string { return f.In("data/safe.txt") }},
		{"relative via dot-dot", func(*testutil.Fixture) string { return filepath.FromSlash("data/../data/safe.txt") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := testutil.NewFixture(t)
			testutil.Symlink(t, tt.target(f), f.In("link"))

			p := f.SB.Join("link")
			if got, want := testutil.Expose(t, p), f.In("data/safe.txt"); got != want {
				t.Errorf("exposed path = %q, want %q", got, want)
			}
			data, err := os.ReadFile(p)
			if err != nil || string(data) != "safe" {
				t.Fatalf("ReadFile() = %q, %v; want %q, nil", data, err, "safe")
			}
		})
	}
}

func TestDanglingLinkInsideCanBeCreatedThrough(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Symlink(t, filepath.FromSlash("data/new.txt"), f.In("pending"))

	if err := os.WriteFile(f.SB.Join("pending"), []byte("hi"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if data, err := stdos.ReadFile(f.In("data/new.txt")); err != nil || string(data) != "hi" {
		t.Fatalf("link target = %q, %v; want %q", data, err, "hi")
	}
}

func TestSymlinkLimit(t *testing.T) {
	t.Run("cycle", func(t *testing.T) {
		f := testutil.NewFixture(t)
		testutil.Symlink(t, "link2", f.In("link1"))
		testutil.Symlink(t, "link1", f.In("link2"))

		_, err := os.Stat(f.SB.Join("link1", "data", "safe.txt"))
		testutil.WantErr(t, err, boxedpath.ErrSymlinkLimit)
	})

	t.Run("self", func(t *testing.T) {
		f := testutil.NewFixture(t)
		testutil.Symlink(t, "self", f.In("self"))

		_, err := os.Stat(f.SB.Join("self"))
		testutil.WantErr(t, err, boxedpath.ErrSymlinkLimit)
	})

	chain := func(t *testing.T, f *testutil.Fixture) {
		// link1 -> link2 -> link3 -> link4 -> data/safe.txt
		testutil.Symlink(t, filepath.FromSlash("data/safe.txt"), f.In("link4"))
		testutil.Symlink(t, "link4", f.In("link3"))
		testutil.Symlink(t, "link3", f.In("link2"))
		testutil.Symlink(t, "link2", f.In("link1"))
	}
	for _, tt := range []struct {
		max     int
		wantErr bool
	}{{0, true}, {3, true}, {4, false}, {5, false}} {
		t.Run("chain of 4 with limit "+strconv.Itoa(tt.max), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithMaxLinkFollows(tt.max))
			chain(t, f)

			_, err := os.ReadFile(f.SB.Join("link1"))
			if tt.wantErr {
				testutil.WantErr(t, err, boxedpath.ErrSymlinkLimit)
			} else if err != nil {
				t.Fatalf("ReadFile() error = %v", err)
			}
		})
	}
}

// TestSwappedLinkIsCaughtAtUse simulates a time-of-check/time-of-use attack:
// a directory is replaced by a link to the outside after a Path through it
// was used successfully.
func TestSwappedLinkIsCaughtAtUse(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.MustWriteFile(t, filepath.Join(f.Outside, "safe.txt"), "secret")
	p := f.SB.Join("data", "safe.txt")
	if _, err := os.ReadFile(p); err != nil {
		t.Fatalf("ReadFile() before swap error = %v", err)
	}

	if err := stdos.Rename(f.In("data"), f.In("data.old")); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, f.Outside, f.In("data"))

	if data, err := os.ReadFile(p); err == nil {
		t.Fatalf("ReadFile() through swapped link returned %q", data)
	}
	if _, err := core.DangerouslyExposeUnderlyingPathString(p); err == nil {
		t.Fatal("exposing accepted the swapped link")
	}
	if err := os.WriteFile(p, []byte("pwned"), 0o644); err == nil {
		t.Fatal("WriteFile() through swapped link succeeded")
	}
	if data, _ := stdos.ReadFile(filepath.Join(f.Outside, "safe.txt")); string(data) != "secret" {
		t.Fatalf("outside file modified: %q", data)
	}
}

func TestLinkOperationsActOnTheLink(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Symlink(t, filepath.FromSlash("data/safe.txt"), f.In("link"))
	p := f.SB.Join("link")

	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat() error = %v", err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("Lstat() mode = %v, want a symbolic link", info.Mode())
	}
	if info, err := os.Stat(p); err != nil || !info.Mode().IsRegular() {
		t.Errorf("Stat() = %v, %v; want a regular file", info, err)
	}

	if err := os.Remove(p); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	if _, err := stdos.Lstat(f.In("link")); !stdos.IsNotExist(err) {
		t.Errorf("link still exists: %v", err)
	}
	if _, err := stdos.Stat(f.In("data/safe.txt")); err != nil {
		t.Errorf("link target was removed: %v", err)
	}
}

func TestOutsideLinkCanBeRemoved(t *testing.T) {
	// Removing a planted link acts on the link, which lies inside, so it is
	// allowed even though following it would escape.
	f := testutil.NewFixture(t)
	testutil.Symlink(t, f.Outside, f.In("evil"))

	if err := os.Remove(f.SB.Join("evil")); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	if _, err := stdos.Stat(filepath.Join(f.Outside, "secret.txt")); err != nil {
		t.Fatalf("link target damaged: %v", err)
	}
}

func TestRemoveAllDoesNotFollowLinks(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.MustMkdirAll(t, f.In("tree"))
	testutil.Symlink(t, f.Outside, f.In("tree/escape"))

	if err := os.RemoveAll(f.SB.Join("tree")); err != nil {
		t.Fatalf("RemoveAll() error = %v", err)
	}
	if _, err := stdos.Stat(filepath.Join(f.Outside, "secret.txt")); err != nil {
		t.Fatalf("RemoveAll() followed a link out of the sandbox: %v", err)
	}
}

func TestUncheckedSymlinksPolicy(t *testing.T) {
	f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(boxedpath.UncheckedSymlinks))
	testutil.Symlink(t, f.Outside, f.In("out"))

	// Lexical protection remains.
	_, err := os.ReadFile(f.SB.Join("../outside/secret.txt"))
	testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)

	// Links are deliberately not inspected.
	if data, err := os.ReadFile(f.SB.Join("out", "secret.txt")); err != nil || string(data) != "secret" {
		t.Fatalf("ReadFile() = %q, %v; want %q", data, err, "secret")
	}
}
