package tests

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
)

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

	if err := testutil.MustJoin(t, sb, "f.txt").WriteFile([]byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "box", "f.txt")); err != nil {
		t.Fatalf("file not created inside the root: %v", err)
	}
}

func TestOf(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		name    string
		input   string
		wantRel string
		wantErr error
	}{
		{"relative", "data/safe.txt", filepath.FromSlash("data/safe.txt"), nil},
		{"absolute inside", f.In("data/safe.txt"), filepath.FromSlash("data/safe.txt"), nil},
		{"absolute root", f.Root, ".", nil},
		{"absolute with inner dot-dot", f.In("data/../data/safe.txt"), filepath.FromSlash("data/safe.txt"), nil},
		{"absolute outside", filepath.Join(f.Outside, "secret.txt"), "", boxedpath.ErrEscapesSandbox},
		{"absolute escaping dot-dot", f.In("../outside/secret.txt"), "", boxedpath.ErrEscapesSandbox},
		{"absolute prefix confusion", f.Root + "_evil", "", boxedpath.ErrEscapesSandbox},
		{"relative traversal", "../outside/secret.txt", "", boxedpath.ErrEscapesSandbox},
		{"empty", "", "", boxedpath.ErrInvalidPath},
		{"nul byte", "data/safe.txt\x00.png", "", boxedpath.ErrInvalidPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := f.SB.Of(tt.input)
			if tt.wantErr != nil {
				testutil.WantErr(t, err, tt.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("Of(%q) error = %v", tt.input, err)
			}
			if got := p.Rel(); got != tt.wantRel {
				t.Errorf("Of(%q).Rel() = %q, want %q", tt.input, got, tt.wantRel)
			}
		})
	}
}

func TestOfAcceptsUnresolvedRootForm(t *testing.T) {
	// A root given through a symbolic link must still accept absolute
	// paths spelled with that link.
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
		p, err := sb.Of(abs)
		if err != nil {
			t.Fatalf("Of(%q) error = %v", abs, err)
		}
		if p.Rel() != "f" {
			t.Errorf("Of(%q).Rel() = %q, want %q", abs, p.Rel(), "f")
		}
	}
}

func TestOfRejectsWindowsRootedForms(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("rooted-but-not-absolute paths exist only on Windows")
	}
	f := testutil.NewFixture(t)
	for _, input := range []string{`\Windows\win.ini`, `C:Windows`, `\\?\C:\Windows`, `\\server\share\x`} {
		t.Run(input, func(t *testing.T) {
			if _, err := f.SB.Of(input); err == nil {
				t.Fatalf("Of(%q) succeeded, want error", input)
			}
		})
	}
}

func TestCloseIsIdempotentAndDisablesIO(t *testing.T) {
	for _, policy := range []boxedpath.SymlinkPolicy{boxedpath.Disallow, boxedpath.UncheckedSymlinks} {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))
			p := testutil.MustJoin(t, f.SB, "data", "safe.txt")

			if err := f.SB.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if err := f.SB.Close(); err != nil {
				t.Fatalf("second Close() error = %v", err)
			}
			if _, err := p.ReadFile(); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("ReadFile() after Close error = %v, want %v", err, os.ErrClosed)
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
	for _, policy := range []boxedpath.SymlinkPolicy{boxedpath.Disallow, boxedpath.UncheckedSymlinks} {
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

			var walked []string
			err = fs.WalkDir(fsys, ".", func(name string, _ fs.DirEntry, err error) error {
				walked = append(walked, name)
				return err
			})
			if err != nil {
				t.Fatalf("WalkDir error = %v", err)
			}
			want := []string{".", "data", "data/safe.txt"}
			if len(walked) != len(want) {
				t.Fatalf("WalkDir visited %q, want %q", walked, want)
			}
		})
	}
}
