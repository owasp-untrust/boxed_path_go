package lexical_test

import (
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/owasp-untrust/boxed_path_go/internal/lexical"
)

func TestSplit(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{".", []string{"."}},
		{"a/b", []string{"a", "b"}},
		{"/a//b/", []string{"a", "b"}},
	}
	if runtime.GOOS == "windows" {
		tests = append(tests, struct {
			in   string
			want []string
		}{`a\b/c`, []string{"a", "b", "c"}})
	} else {
		tests = append(tests, struct {
			in   string
			want []string
		}{`a\b/c`, []string{`a\b`, "c"}})
	}
	for _, tt := range tests {
		if got := lexical.Split(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("Split(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestJoin(t *testing.T) {
	if got := lexical.Join(nil); got != "." {
		t.Errorf("Join(nil) = %q, want %q", got, ".")
	}
	if got, want := lexical.Join([]string{"a", "b"}), filepath.Join("a", "b"); got != want {
		t.Errorf("Join(a, b) = %q, want %q", got, want)
	}
}

func TestEscapesAndIsRooted(t *testing.T) {
	type tc struct {
		in      string
		rooted  bool
		escapes bool
	}
	tests := []tc{
		{".", false, false},
		{"a", false, false},
		{"..a", false, false},
		{"a..", false, false},
		{"..", false, true},
		{filepath.FromSlash("../a"), false, true},
	}
	if runtime.GOOS == "windows" {
		tests = append(tests,
			tc{`C:\x`, true, true},
			tc{`C:x`, true, true},
			tc{`\x`, true, true},
			tc{`\\server\share`, true, true},
		)
	} else {
		tests = append(tests,
			tc{"/x", true, true},
			tc{`C:x`, false, false}, // an ordinary file name on Unix
		)
	}
	for _, tt := range tests {
		if got := lexical.IsRooted(tt.in); got != tt.rooted {
			t.Errorf("IsRooted(%q) = %v, want %v", tt.in, got, tt.rooted)
		}
		if got := lexical.Escapes(tt.in); got != tt.escapes {
			t.Errorf("Escapes(%q) = %v, want %v", tt.in, got, tt.escapes)
		}
	}
}

func TestWithin(t *testing.T) {
	base := filepath.Join(t.TempDir(), "root")
	alt := filepath.Join(t.TempDir(), "alias")

	tests := []struct {
		abs     string
		wantRel string
		wantOK  bool
	}{
		{base, ".", true},
		{filepath.Join(base, "a", "b"), filepath.Join("a", "b"), true},
		{filepath.Join(alt, "c"), "c", true},
		{filepath.Dir(base), "", false},
		{base + "_evil", "", false},
	}
	for _, tt := range tests {
		rel, ok := lexical.Within(tt.abs, base, alt)
		if rel != tt.wantRel || ok != tt.wantOK {
			t.Errorf("Within(%q) = %q, %v; want %q, %v", tt.abs, rel, ok, tt.wantRel, tt.wantOK)
		}
	}
}
