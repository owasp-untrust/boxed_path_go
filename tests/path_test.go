package tests

import (
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
	"github.com/owasp-untrust/boxed_path_go/os"
)

func TestJoinRecordsTraversal(t *testing.T) {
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
			p := f.SB.Join(f.SB.Root(), tt.elem...)
			testutil.WantErr(t, p.Err(), boxedpath.ErrEscapesSandbox)

			// The recorded error is what every file operation reports.
			_, err := os.ReadFile(p)
			testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
		})
	}
}

func TestJoinRecordsInvalidElements(t *testing.T) {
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
			testutil.WantErr(t, f.SB.Join(f.SB.Root(), tt.elem...).Err(), boxedpath.ErrInvalidPath)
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
			p := f.SB.Join(f.SB.Root(), tt.elem...)
			if got, want := testutil.Rel(t, p), filepath.FromSlash(tt.wantRel); got != want {
				t.Errorf("Join(root, %q) = %q, want %q", tt.elem, got, want)
			}
		})
	}
}

func TestStringAndPathBasesAreEquivalent(t *testing.T) {
	f := testutil.NewFixture(t)
	want := f.SB.Join(f.SB.Root(), "data", "safe.txt")

	for name, got := range map[string]boxedpath.Path{
		"relative string base": f.SB.Join("data", "safe.txt"),
		"single string":        f.SB.Join("data/safe.txt"),
		"empty string base":    f.SB.Join("", "data", "safe.txt"),
		"absolute root string": f.SB.Join(f.Root, "data", "safe.txt"),
		"path base":            f.SB.Join(f.SB.Join("data"), "safe.txt"),
		"clean":                f.SB.Clean("data/./x/../safe.txt"),
	} {
		if got != want {
			t.Errorf("%s: got %v (err %v), want %v", name, got, got.Err(), want)
		}
	}
}

func TestJoinIsRelativeToPathBase(t *testing.T) {
	f := testutil.NewFixture(t)
	data := f.SB.Join("data")

	if got := testutil.Rel(t, f.SB.Join(data, "..", "data", "safe.txt")); got != filepath.FromSlash("data/safe.txt") {
		t.Errorf("Join = %q, want %q", got, filepath.FromSlash("data/safe.txt"))
	}
	testutil.WantErr(t, f.SB.Join(data, "..", "..").Err(), boxedpath.ErrEscapesSandbox)
}

func TestInvalidPathStaysInvalid(t *testing.T) {
	f := testutil.NewFixture(t)
	bad := f.SB.Join("../escape")
	want := bad.Err()

	for name, p := range map[string]boxedpath.Path{
		"Join":       f.SB.Join(bad, "x"),
		"Join ..":    f.SB.Join(bad, "..", "..", "data"),
		"Dir":        f.SB.Dir(bad),
		"Clean":      f.SB.Clean(bad),
		"Dir of Dir": f.SB.Dir(f.SB.Dir(bad)),
	} {
		if p.Err() != want {
			t.Errorf("%s: Err() = %v, want the original %v", name, p.Err(), want)
		}
	}
	if dir, file := f.SB.Split(bad); dir.Err() != want || file != "" {
		t.Errorf("Split() = %v, %q; want invalid, \"\"", dir, file)
	}
	if got := f.SB.Base(bad); got != "" {
		t.Errorf("Base() = %q, want \"\"", got)
	}
	if got := f.SB.Ext(bad); got != "" {
		t.Errorf("Ext() = %q, want \"\"", got)
	}
	if _, err := f.SB.Rel(bad, "data"); err != want {
		t.Errorf("Rel(bad, ...) error = %v, want %v", err, want)
	}
	if _, err := f.SB.Rel("data", bad); err != want {
		t.Errorf("Rel(..., bad) error = %v, want %v", err, want)
	}
}

func TestPathsCannotCrossSandboxes(t *testing.T) {
	a, b := testutil.NewFixture(t), testutil.NewFixture(t)
	pa := a.SB.Join("data", "safe.txt")

	testutil.WantErr(t, b.SB.Join(pa).Err(), boxedpath.ErrCrossSandbox)
	testutil.WantErr(t, b.SB.Dir(pa).Err(), boxedpath.ErrCrossSandbox)
	_, err := b.SB.Rel(b.SB.Root(), pa)
	testutil.WantErr(t, err, boxedpath.ErrCrossSandbox)

	if pa == b.SB.Join("data", "safe.txt") {
		t.Error("paths from different sandboxes compare equal")
	}
}

func TestDir(t *testing.T) {
	f := testutil.NewFixture(t)
	p := f.SB.Join("a", "b", "c.txt")

	var chain []string
	for !p.IsRoot() {
		p = f.SB.Dir(p)
		chain = append(chain, filepath.ToSlash(testutil.Rel(t, p)))
	}
	if want := []string{"a/b", "a", "."}; !slices.Equal(chain, want) {
		t.Errorf("Dir chain = %q, want %q", chain, want)
	}
	if root := f.SB.Root(); f.SB.Dir(root) != root {
		t.Error("Dir(root) is not the root")
	}
	if f.SB.Dir("a/b") != f.SB.Join("a") {
		t.Error("Dir of a string differs from Dir of the Path")
	}
}

func TestNameFunctions(t *testing.T) {
	f := testutil.NewFixture(t)
	p := f.SB.Join("docs", "report.final.pdf")

	if got := f.SB.Base(p); got != "report.final.pdf" {
		t.Errorf("Base() = %q", got)
	}
	if got := f.SB.Base(f.SB.Root()); got != "." {
		t.Errorf("Base(root) = %q, want %q", got, ".")
	}
	if got := f.SB.Ext(p); got != ".pdf" {
		t.Errorf("Ext() = %q", got)
	}
	if got := f.SB.Ext("docs/README"); got != "" {
		t.Errorf("Ext(no extension) = %q", got)
	}
	if !f.SB.Root().IsRoot() || p.IsRoot() || (boxedpath.Path{}).IsRoot() {
		t.Error("IsRoot() is wrong")
	}
	if p.Sandbox() != f.SB {
		t.Error("Sandbox() is not the creating sandbox")
	}
}

func TestSplit(t *testing.T) {
	f := testutil.NewFixture(t)

	dir, file := f.SB.Split("docs/report.txt")
	if dir != f.SB.Join("docs") || file != "report.txt" {
		t.Errorf("Split() = %v, %q", dir, file)
	}
	if f.SB.Join(dir, file) != f.SB.Join("docs/report.txt") {
		t.Error("Join(Split(p)) != p")
	}
	if dir, file := f.SB.Split(f.SB.Root()); dir != f.SB.Root() || file != "" {
		t.Errorf("Split(root) = %v, %q", dir, file)
	}
}

func TestRel(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct{ base, target, want string }{
		{"", "a/b", "a/b"},
		{"a", "a/b/c", "b/c"},
		{"a/b", "a/c", "../c"},
		{"a", "a", "."},
		{"a/b", "", "../.."},
	}
	for _, tt := range tests {
		got, err := f.SB.Rel(tt.base, tt.target)
		if err != nil {
			t.Fatalf("Rel(%q, %q) error = %v", tt.base, tt.target, err)
		}
		if want := filepath.FromSlash(tt.want); got != want {
			t.Errorf("Rel(%q, %q) = %q, want %q", tt.base, tt.target, got, want)
		}
	}

	// Mixed argument types.
	if got, _ := f.SB.Rel(f.SB.Root(), "x/y"); got != filepath.FromSlash("x/y") {
		t.Errorf("Rel(root, %q) = %q", "x/y", got)
	}
}

func TestStringMasksHostLocation(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		path boxedpath.Path
		want string
	}{
		{f.SB.Root(), "[SANDBOX_ROOT]"},
		{f.SB.Join("data", "safe.txt"), "[SANDBOX_ROOT]/data/safe.txt"},
		{f.SB.Join(f.In("data")), "[SANDBOX_ROOT]/data"},
		{f.SB.Join("../x"), "[INVALID_PATH]"},
		{boxedpath.Path{}, "[INVALID_PATH]"},
	}
	for _, tt := range tests {
		if got := tt.path.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestErrorsReportCallerInput(t *testing.T) {
	f := testutil.NewFixture(t)

	tests := []struct {
		path boxedpath.Path
		want string
	}{
		{f.SB.Join("uploads", "../../x"), "boxedpath: join uploads/../../x: path escapes sandbox"},
		{f.SB.Join(f.SB.Root(), "..", "x"), "boxedpath: join ../x: path escapes sandbox"},
		{f.SB.Join("../x"), "boxedpath: join ../x: path escapes sandbox"},
		{f.SB.Join("a", "b\x00"), "boxedpath: join a/b\x00: invalid path"},
	}
	for _, tt := range tests {
		if got := tt.path.Err().Error(); got != tt.want {
			t.Errorf("Err() = %q, want %q", got, tt.want)
		}
	}
}

func TestErrorsDoNotDiscloseHostLocation(t *testing.T) {
	for _, policy := range policies {
		t.Run(policy.String(), func(t *testing.T) {
			f := testutil.NewFixture(t, boxedpath.WithSymlinkPolicy(policy))

			_, readErr := os.ReadFile(f.SB.Join("missing.txt"))
			renameErr := os.Rename(f.SB.Join("missing.txt"), f.SB.Join("b.txt"))
			for _, err := range []error{f.SB.Join("../../x").Err(), readErr, renameErr} {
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
	f := testutil.NewFixture(t)
	var zero boxedpath.Path

	testutil.WantErr(t, zero.Err(), boxedpath.ErrInvalidPath)
	testutil.WantErr(t, f.SB.Join(zero, "x").Err(), boxedpath.ErrInvalidPath)
	testutil.WantErr(t, f.SB.Dir(zero).Err(), boxedpath.ErrInvalidPath)
	_, err := os.ReadFile(zero)
	testutil.WantErr(t, err, boxedpath.ErrInvalidPath)
	if zero.Sandbox() != nil {
		t.Error("zero Path has a sandbox")
	}
	if errors.Is(f.SB.Root().Err(), boxedpath.ErrInvalidPath) {
		t.Error("root Path is invalid")
	}
}
