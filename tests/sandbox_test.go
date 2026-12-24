package tests

import (
	"errors"
	"io/fs"
	stdos "os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
	"github.com/owasp-untrust/boxed_path_go/os"
)

// policies lists every policy; operations must behave alike under all of
// them when no links are involved.
var policies = []boxedpath.SymlinkPolicy{boxedpath.Disallow, boxedpath.UncheckedSymlinks}

func TestNewRejectsInvalidRoots(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file.txt")
	testutil.MustWriteFile(t, file, "x")

	tests := []struct {
		name string
		root string
		want error // nil means any error
	}{
		{"empty", "", boxedpath.ErrInvalidPath},
		{"nul byte", dir + "\x00", boxedpath.ErrInvalidPath},
		{"missing", filepath.Join(dir, "missing"), fs.ErrNotExist},
		{"regular file", file, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sb, err := boxedpath.New(tt.root)
			if err == nil {
				sb.Close()
				t.Fatalf("New(%q) succeeded, want error", tt.root)
			}
			if tt.want != nil {
				testutil.WantErr(t, err, tt.want)
			}
		})
	}
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	dir := t.TempDir()
	for name, opt := range map[string]boxedpath.Option{
		"negative max link follows": boxedpath.WithMaxLinkFollows(-1),
		"unknown policy":            boxedpath.WithSymlinkPolicy(boxedpath.SymlinkPolicy(42)),
	} {
		t.Run(name, func(t *testing.T) {
			if sb, err := boxedpath.New(dir, opt); err == nil {
				sb.Close()
				t.Fatal("New succeeded, want error")
			}
		})
	}
}

func TestNewOptions(t *testing.T) {
	f := testutil.NewFixture(t)
	if got := f.SB.Policy(); got != boxedpath.Disallow {
		t.Errorf("default Policy() = %v, want %v", got, boxedpath.Disallow)
	}
	if got := f.SB.MaxLinkFollows(); got != boxedpath.DefaultMaxLinkFollows {
		t.Errorf("default MaxLinkFollows() = %d, want %d", got, boxedpath.DefaultMaxLinkFollows)
	}

	g := testutil.NewFixture(t,
		boxedpath.WithSymlinkPolicy(boxedpath.UncheckedSymlinks),
		boxedpath.WithMaxLinkFollows(3))
	if got := g.SB.Policy(); got != boxedpath.UncheckedSymlinks {
		t.Errorf("Policy() = %v, want %v", got, boxedpath.UncheckedSymlinks)
	}
	if got := g.SB.MaxLinkFollows(); got != 3 {
		t.Errorf("MaxLinkFollows() = %d, want 3", got)
	}
}

func TestNewRelativeRoot(t *testing.T) {
	dir := t.TempDir()
	testutil.MustMkdirAll(t, filepath.Join(dir, "box"))
	t.Chdir(dir)

	sb, err := boxedpath.New("box")
	if err != nil {
		t.Fatalf("New(%q) error = %v", "box", err)
	}
	defer sb.Close()

	if err := os.WriteFile(sb.Join("", "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := stdos.Stat(filepath.Join(dir, "box", "f.txt")); err != nil {
		t.Fatalf("file not created inside the root: %v", err)
	}
}

func TestWithSandbox(t *testing.T) {
	t.Run("closes after use", func(t *testing.T) {
		f := testutil.NewFixture(t)
		var kept boxedpath.Path
		err := boxedpath.WithSandbox(f.Root, func(sb *boxedpath.Sandbox) error {
			kept = sb.Join("data", "safe.txt")
			data, err := os.ReadFile(kept)
			if err == nil && string(data) != "safe" {
				t.Errorf("ReadFile() = %q, want %q", data, "safe")
			}
			return err
		})
		if err != nil {
			t.Fatalf("WithSandbox() error = %v", err)
		}
		if _, err := os.ReadFile(kept); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("ReadFile() after WithSandbox error = %v, want %v", err, os.ErrClosed)
		}
	})

	t.Run("returns the callback error", func(t *testing.T) {
		f := testutil.NewFixture(t)
		want := errors.New("callback failed")
		err := boxedpath.WithSandbox(f.Root, func(*boxedpath.Sandbox) error { return want })
		if !errors.Is(err, want) {
			t.Fatalf("WithSandbox() error = %v, want %v", err, want)
		}
	})

	t.Run("returns the New error without calling back", func(t *testing.T) {
		err := boxedpath.WithSandbox(filepath.Join(t.TempDir(), "missing"), func(*boxedpath.Sandbox) error {
			t.Fatal("callback called for a missing root")
			return nil
		})
		testutil.WantErr(t, err, fs.ErrNotExist)
	})

	t.Run("passes options", func(t *testing.T) {
		f := testutil.NewFixture(t)
		err := boxedpath.WithSandbox(f.Root, func(sb *boxedpath.Sandbox) error {
			if sb.MaxLinkFollows() != 7 {
				t.Errorf("MaxLinkFollows() = %d, want 7", sb.MaxLinkFollows())
			}
			return nil
		}, boxedpath.WithMaxLinkFollows(7))
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestAbsoluteStringInput(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		name    string
		input   string
		wantRel string
		wantErr error
	}{
		{"relative", "data/safe.txt", "data/safe.txt", nil},
		{"absolute inside", f.In("data/safe.txt"), "data/safe.txt", nil},
		{"absolute root", f.Root, ".", nil},
		{"absolute with inner dot-dot", f.In("data/../data/safe.txt"), "data/safe.txt", nil},
		{"absolute outside", filepath.Join(f.Outside, "secret.txt"), "", boxedpath.ErrEscapesSandbox},
		{"absolute escaping dot-dot", f.In("../outside/secret.txt"), "", boxedpath.ErrEscapesSandbox},
		{"absolute prefix confusion", f.Root + "_evil", "", boxedpath.ErrEscapesSandbox},
		{"relative traversal", "../outside/secret.txt", "", boxedpath.ErrEscapesSandbox},
		{"empty is the root", "", ".", nil},
		{"nul byte", "data/safe.txt\x00.png", "", boxedpath.ErrInvalidPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := f.SB.Clean(tt.input)
			if tt.wantErr != nil {
				testutil.WantErr(t, p.Err(), tt.wantErr)
				return
			}
			if got, want := testutil.Rel(t, p), filepath.FromSlash(tt.wantRel); got != want {
				t.Errorf("Clean(%q) = %q, want %q", tt.input, got, want)
			}
		})
	}
}

func TestAbsoluteInputThroughLinkedRoot(t *testing.T) {
	// A root given through a symbolic link must accept absolute paths
	// spelled through the link as well as physical ones.
	base := testutil.RealPath(t, t.TempDir())
	real := filepath.Join(base, "real")
	testutil.MustMkdirAll(t, real)
	link := filepath.Join(base, "link")
	testutil.Symlink(t, real, link)

	sb, err := boxedpath.New(link)
	if err != nil {
		t.Fatalf("New(%q) error = %v", link, err)
	}
	defer sb.Close()

	for _, abs := range []string{filepath.Join(link, "f"), filepath.Join(real, "f")} {
		if got := testutil.Rel(t, sb.Join(abs)); got != "f" {
			t.Errorf("Join(%q) = %q, want %q", abs, got, "f")
		}
	}
}

func TestWindowsRootedStringsAreRejected(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rooted-but-not-absolute paths exist only on Windows")
	}
	f := testutil.NewFixture(t)
	for _, input := range []string{`\Windows\win.ini`, `C:Windows`, `\\?\C:\Windows`, `\\server\share\x`} {
		t.Run(input, func(t *testing.T) {
			if f.SB.Join(input).Err() == nil {
				t.Fatalf("Join(%q) is valid, want error", input)
			}
		})
	}
}

func TestCloseIsIdempotentAndDisablesIO(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			p := f.SB.Join("data", "safe.txt")

			if err := f.SB.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if err := f.SB.Close(); err != nil {
				t.Fatalf("second Close() error = %v", err)
			}
			_, err := os.ReadFile(p)
			testutil.WantErr(t, err, os.ErrClosed)

			// Path manipulation is lexical and keeps working.
			if q := f.SB.Dir(p); q.Err() != nil {
				t.Fatalf("Dir() after Close error = %v", q.Err())
			}
		})
	}
}

func TestSymlinkPolicyString(t *testing.T) {
	tests := map[boxedpath.SymlinkPolicy]string{
		boxedpath.Disallow:          "Disallow",
		boxedpath.UncheckedSymlinks: "UncheckedSymlinks",
		boxedpath.SymlinkPolicy(9):  "SymlinkPolicy(9)",
	}
	for p, want := range tests {
		if got := p.String(); got != want {
			t.Errorf("SymlinkPolicy(%d).String() = %q, want %q", int(p), got, want)
		}
	}
}

func TestFS(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			fsys := f.SB.FS()

			data, err := fs.ReadFile(fsys, "data/safe.txt")
			if err != nil || string(data) != "safe" {
				t.Fatalf("ReadFile = %q, %v; want %q, nil", data, err, "safe")
			}
			if _, err := fs.ReadFile(fsys, "../outside/secret.txt"); err == nil {
				t.Fatal("ReadFile escaped the sandbox")
			}
		})
	}
}

func TestWalkDir(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			testutil.MustMkdirAll(t, f.In("data/sub/skipped"))
			testutil.MustWriteFile(t, f.In("data/sub/skipped/x"), "x")

			var walked []string
			err := f.SB.WalkDir(f.SB.Root(), func(p boxedpath.Path, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if p.Sandbox() != f.SB {
					t.Errorf("walked Path %v belongs to another sandbox", p)
				}
				walked = append(walked, p.String())
				if f.SB.Base(p) == "skipped" {
					return fs.SkipDir
				}
				return nil
			})
			if err != nil {
				t.Fatalf("WalkDir() error = %v", err)
			}
			want := []string{
				"[SANDBOX_ROOT]",
				"[SANDBOX_ROOT]/data",
				"[SANDBOX_ROOT]/data/safe.txt",
				"[SANDBOX_ROOT]/data/sub",
				"[SANDBOX_ROOT]/data/sub/skipped",
			}
			if !slices.Equal(walked, want) {
				t.Fatalf("WalkDir visited %q, want %q", walked, want)
			}
		})
	}
}

func TestWalkDirFromSubdirectoryString(t *testing.T) {
	f := testutil.NewFixture(t)
	var walked []string
	err := f.SB.WalkDir("data", func(p boxedpath.Path, _ fs.DirEntry, err error) error {
		walked = append(walked, p.String())
		return err
	})
	if err != nil {
		t.Fatalf("WalkDir() error = %v", err)
	}
	if want := []string{"[SANDBOX_ROOT]/data", "[SANDBOX_ROOT]/data/safe.txt"}; !slices.Equal(walked, want) {
		t.Fatalf("WalkDir visited %q, want %q", walked, want)
	}
}

func TestWalkDirKeepsSpellingThroughLink(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Symlink(t, "data", f.In("alias"))

	var walked []string
	err := f.SB.WalkDir("alias", func(p boxedpath.Path, _ fs.DirEntry, err error) error {
		walked = append(walked, p.String())
		return err
	})
	if err != nil {
		t.Fatalf("WalkDir() error = %v", err)
	}
	if want := []string{"[SANDBOX_ROOT]/alias", "[SANDBOX_ROOT]/alias/safe.txt"}; !slices.Equal(walked, want) {
		t.Fatalf("WalkDir visited %q, want %q", walked, want)
	}
}

func TestWalkDirRejectsInvalidAndEscapingRoots(t *testing.T) {
	f := testutil.NewFixture(t)
	noCall := func(boxedpath.Path, fs.DirEntry, error) error {
		t.Fatal("WalkDir called fn for a rejected root")
		return nil
	}
	testutil.WantErr(t, f.SB.WalkDir("../outside", noCall), boxedpath.ErrEscapesSandbox)

	testutil.Symlink(t, f.Outside, f.In("evil"))
	testutil.WantErr(t, f.SB.WalkDir("evil", noCall), boxedpath.ErrEscapesSandbox)
}
