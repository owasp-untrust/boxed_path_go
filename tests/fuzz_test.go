package tests

import (
	"path/filepath"
	"strings"
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/core"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
)

// FuzzJoin checks the module's central invariant: whatever the input, a
// Path built from it either is rejected when used or designates a physical
// location inside the sandbox.
func FuzzJoin(f *testing.F) {
	for _, seed := range []string{
		"", ".", "..", "../x", "a/../../b", "data/safe.txt", "/etc/passwd",
		`..\..\windows`, "C:x", `\\?\C:\`, "NUL", "a:b", "a\x00b", "....//x",
		"data/./../data/../..", "~/x", "%2e%2e/x", "a/b/c/../../../..",
	} {
		f.Add(seed)
	}

	fx := testutil.NewFixture(f)
	sb := fx.SB

	f.Fuzz(func(t *testing.T, input string) {
		for name, p := range map[string]boxedpath.Path{
			"string base":  sb.Join(input),
			"element":      sb.Join(sb.Root(), input),
			"under data":   sb.Join("data", input),
			"dir":          sb.Dir(input),
			"split dir":    func() boxedpath.Path { d, _ := sb.Split(input); return d }(),
			"joined twice": sb.Join(sb.Join("data", input), input),
		} {
			got, err := core.DangerouslyExposeUnderlyingPathString(p)
			if err != nil {
				continue
			}
			rel, err := filepath.Rel(fx.Root, got)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Fatalf("%s: input %q resolved outside the sandbox: %q", name, input, got)
			}
		}
	})
}
