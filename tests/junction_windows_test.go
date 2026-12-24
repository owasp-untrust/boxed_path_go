//go:build windows

package tests

import (
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
	"github.com/owasp-untrust/boxed_path_go/os"
)

func TestJunctionToOutsideIsRejected(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Junction(t, f.Outside, f.In("evil"))

	for _, elem := range []string{"evil", `evil\secret.txt`, `evil\new.txt`} {
		_, err := os.ReadFile(f.SB.Join(elem))
		testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
		testutil.WantErr(t, os.WriteFile(f.SB.Join(elem), nil, 0o644), boxedpath.ErrEscapesSandbox)
	}
}

func TestJunctionInsideIsFollowed(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Junction(t, f.In("data"), f.In("alias"))

	p := f.SB.Join("alias", "safe.txt")
	if got, want := testutil.Expose(t, p), f.In("data/safe.txt"); got != want {
		t.Errorf("exposed path = %q, want %q", got, want)
	}
	if data, err := os.ReadFile(p); err != nil || string(data) != "safe" {
		t.Fatalf("ReadFile() = %q, %v; want %q", data, err, "safe")
	}
}

func TestSwappedJunctionIsCaughtAtUse(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.MustWriteFile(t, f.Outside+`\safe.txt`, "secret")
	p := f.SB.Join("data", "safe.txt")

	if err := os.RemoveAll(f.SB.Join("data")); err != nil {
		t.Fatal(err)
	}
	testutil.Junction(t, f.Outside, f.In("data"))

	if data, err := os.ReadFile(p); err == nil {
		t.Fatalf("ReadFile() through swapped junction returned %q", data)
	}
}
