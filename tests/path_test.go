package tests

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
)

func TestJoinRejectsTraversal(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		name string
		elem []string
	}{
		{"parent", []string{".."}},
		{"sibling", []string{"../outside/secret.txt"}},
		{"deep", []string{"../../../../../../../../etc/passwd"}},
		{"after descent", []string{"data/../../outside"}},
		{"split across elements", []string{"data", "..", "..", "outside"}},
		{"backslash on windows", []string{filepath.FromSlash("data/../../outside")}},
		{"prefix confusion", []string{"../" + filepath.Base(f.Root) + "_evil"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.SB.Join(tt.elem...)
			testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
		})
	}
}

func TestJoinRejectsInvalidElements(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		name string
		elem []string
	}{
		{"absolute", []string{filepath.Join(f.Outside, "secret.txt")}},
		{"absolute later element", []string{"data", string(filepath.Separator) + "etc"}},
		{"nul byte", []string{"safe.txt\x00.jpg"}},
	}
	if runtime.GOOS == "windows" {
		tests = append(tests, []struct {
			name string
			elem []string
		}{
			{"drive relative", []string{`C:secret`}},
			{"alternate data stream", []string{`data\safe.txt:hidden`}},
			{"reserved device", []string{"NUL"}},
			{"reserved device in subdirectory", []string{`data\CON`}},
			{"reserved console device", []string{"CONIN$"}},
			{"UNC", []string{`\\server\share`}},
		}...)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.SB.Join(tt.elem...)
			testutil.WantErr(t, err, boxedpath.ErrInvalidPath)
		})
	}
}

func TestJoinAcceptsPathsInside(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		elem    []string
		wantRel string
	}{
		{nil, "."},
		{[]string{""}, "."},
		{[]string{"."}, "."},
		{[]string{"data"}, "data"},
		{[]string{"data", "safe.txt"}, "data/safe.txt"},
		{[]string{"data/./safe.txt"}, "data/safe.txt"},
		{[]string{"data/../data/safe.txt"}, "data/safe.txt"},
		{[]string{"data", ".."}, "."},
		{[]string{"new/dir/file.txt"}, "new/dir/file.txt"},
		{[]string{"data//safe.txt"}, "data/safe.txt"},
		{[]string{"..data"}, "..data"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.elem, "|"), func(t *testing.T) {
			p, err := f.SB.Join(tt.elem...)
			if err != nil {
				t.Fatalf("Join(%q) error = %v", tt.elem, err)
			}
			if want := filepath.FromSlash(tt.wantRel); p.Rel() != want {
				t.Errorf("Join(%q).Rel() = %q, want %q", tt.elem, p.Rel(), want)
			}
		})
	}
}

func TestJoinIsRelativeToPath(t *testing.T) {
	f := testutil.NewFixture(t)
	data := testutil.MustJoin(t, f.SB, "data")

	p, err := data.Join("..", "data", "safe.txt")
	if err != nil {
		t.Fatalf("Join error = %v", err)
	}
	if want := filepath.FromSlash("data/safe.txt"); p.Rel() != want {
		t.Errorf("Rel() = %q, want %q", p.Rel(), want)
	}
	if _, err := data.Join("..", ".."); err == nil {
		t.Error("Join escaped from a subdirectory")
	}
}

func TestPathEquality(t *testing.T) {
	f := testutil.NewFixture(t)
	a := testutil.MustJoin(t, f.SB, "data", "safe.txt")
	b := testutil.MustJoin(t, f.SB, "data/./x/../safe.txt")
	if a != b {
		t.Errorf("equivalent paths compare unequal: %v != %v", a, b)
	}

	other := testutil.NewFixture(t)
	if a == testutil.MustJoin(t, other.SB, "data", "safe.txt") {
		t.Error("paths from different sandboxes compare equal")
	}
}

func TestParent(t *testing.T) {
	f := testutil.NewFixture(t)
	p := testutil.MustJoin(t, f.SB, "a", "b", "c.txt")

	var chain []string
	for !p.IsRoot() {
		p = p.Parent()
		chain = append(chain, filepath.ToSlash(p.Rel()))
	}
	if want := []string{"a/b", "a", "."}; !slices.Equal(chain, want) {
		t.Errorf("parent chain = %q, want %q", chain, want)
	}
	if root := f.SB.Root(); root.Parent() != root {
		t.Error("root.Parent() is not the root")
	}
}

func TestNameAccessors(t *testing.T) {
	f := testutil.NewFixture(t)
	p := testutil.MustJoin(t, f.SB, "docs", "report.final.pdf")

	if got := p.Base(); got != "report.final.pdf" {
		t.Errorf("Base() = %q", got)
	}
	if got := p.Ext(); got != ".pdf" {
		t.Errorf("Ext() = %q", got)
	}
	if got := p.Parts(); !slices.Equal(got, []string{"docs", "report.final.pdf"}) {
		t.Errorf("Parts() = %q", got)
	}
	if got := f.SB.Root().Parts(); got != nil {
		t.Errorf("root Parts() = %q, want nil", got)
	}
	if !f.SB.Root().IsRoot() || p.IsRoot() {
		t.Error("IsRoot() is wrong")
	}
	if p.Sandbox() != f.SB {
		t.Error("Sandbox() is not the creating sandbox")
	}
}

func TestWithExt(t *testing.T) {
	f := testutil.NewFixture(t)
	p := testutil.MustJoin(t, f.SB, "docs", "report.txt")

	tests := []struct{ ext, want string }{
		{".md", "docs/report.md"},
		{"", "docs/report"},
		{".tar.gz", "docs/report.tar.gz"},
	}
	for _, tt := range tests {
		got, err := p.WithExt(tt.ext)
		if err != nil {
			t.Fatalf("WithExt(%q) error = %v", tt.ext, err)
		}
		if want := filepath.FromSlash(tt.want); got.Rel() != want {
			t.Errorf("WithExt(%q).Rel() = %q, want %q", tt.ext, got.Rel(), want)
		}
	}

	_, err := p.WithExt("/../../../etc/passwd")
	testutil.WantErr(t, err, boxedpath.ErrInvalidPath)
	_, err = f.SB.Root().WithExt(".txt")
	testutil.WantErr(t, err, boxedpath.ErrSandboxRoot)
}

func TestStringMasksHostLocation(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		path boxedpath.Path
		want string
	}{
		{f.SB.Root(), "[SANDBOX_ROOT]"},
		{testutil.MustJoin(t, f.SB, "data", "safe.txt"), "[SANDBOX_ROOT]/data/safe.txt"},
		{boxedpath.Path{}, ""},
	}
	for _, tt := range tests {
		if got := tt.path.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestErrorsDoNotDiscloseHostLocation(t *testing.T) {
	for _, policy := range []boxedpath.SymlinkPolicy{boxedpath.Disallow, boxedpath.UncheckedSymlinks} {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))

			_, joinErr := f.SB.Join("../../x")
			_, readErr := testutil.MustJoin(t, f.SB, "missing.txt").ReadFile()
			renameErr := testutil.MustJoin(t, f.SB, "missing.txt").Rename(testutil.MustJoin(t, f.SB, "b.txt"))
			for _, err := range []error{joinErr, readErr, renameErr} {
				if err == nil {
					t.Fatal("operation succeeded, want error")
				}
				if strings.Contains(err.Error(), filepath.Dir(f.Root)) {
					t.Errorf("error %q discloses the host location", err)
				}
			}
		})
	}
}

func TestZeroPath(t *testing.T) {
	var p boxedpath.Path
	if _, err := p.Join("x"); err == nil {
		t.Error("Join on zero Path succeeded")
	}
	if _, err := p.ReadFile(); err == nil {
		t.Error("ReadFile on zero Path succeeded")
	}
	if _, err := p.ValidateAndExpose(); err == nil {
		t.Error("ValidateAndExpose on zero Path succeeded")
	}
	if _, err := p.WithExt(".x"); err == nil {
		t.Error("WithExt on zero Path succeeded")
	}
	if p.UnsafeString() != "" {
		t.Error("UnsafeString on zero Path is not empty")
	}
}

func TestValidateAndExposeAndUnsafeString(t *testing.T) {
	f := testutil.NewFixture(t)
	p := testutil.MustJoin(t, f.SB, "data", "safe.txt")

	got, err := p.ValidateAndExpose()
	if err != nil {
		t.Fatalf("ValidateAndExpose() error = %v", err)
	}
	if want := f.In("data/safe.txt"); got != want {
		t.Errorf("ValidateAndExpose() = %q, want %q", got, want)
	}
	if want := f.In("data/safe.txt"); p.UnsafeString() != want {
		t.Errorf("UnsafeString() = %q, want %q", p.UnsafeString(), want)
	}
}
