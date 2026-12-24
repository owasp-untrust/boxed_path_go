package tests

import (
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"

	"path/filepath"
	"strings"
	"testing"
)

// FuzzJoin checks the package's central invariant: whatever the input,
// Join either fails or yields a path whose physical location is inside the
// sandbox.
func FuzzJoin(f *testing.F) {
	for _, seed := range []string{
		"", ".", "..", "../x", "a/../../b", "data/safe.txt", "/etc/passwd",
		`..\..\windows`, "C:x", `\\?\C:\`, "NUL", "a:b", "a\x00b", "....//x",
		"data/./../data/../..", "~/x", "%2e%2e/x", "a/b/c/../../../..",
	} {
		f.Add(seed)
	}

	fx := testutil.NewFixture(f)

	f.Fuzz(func(t *testing.T, input string) {
		for _, join := range []func() (string, error){
			func() (string, error) {
				p, err := fx.SB.Join(input)
				if err != nil {
					return "", err
				}
				return p.ValidateAndExpose()
			},
			func() (string, error) {
				p, err := fx.SB.Of(input)
				if err != nil {
					return "", err
				}
				return p.ValidateAndExpose()
			},
		} {
			got, err := join()
			if err != nil {
				continue
			}
			rel, err := filepath.Rel(fx.Root, got)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Fatalf("input %q resolved outside the sandbox: %q", input, got)
			}
		}
	})
}
