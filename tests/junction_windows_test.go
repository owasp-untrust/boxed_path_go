//go:build windows

package tests

import (
	"testing"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/testutil"
)

func TestJunctionToOutsideIsRejected(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Junction(t, f.Outside, f.In("evil"))

	for _, elem := range []string{"evil", `evil\secret.txt`, `evil\new.txt`} {
		_, err := f.SB.Join(elem)
		testutil.WantErr(t, err, boxedpath.ErrEscapesSandbox)
	}
}

func TestJunctionInsideIsFollowed(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.Junction(t, f.In("data"), f.In("alias"))

	p := testutil.MustJoin(t, f.SB, "alias", "safe.txt")
	got, err := p.ValidateAndExpose()
	if err != nil {
		t.Fatalf("ValidateAndExpose() error = %v", err)
	}
	if want := f.In("data/safe.txt"); got != want {
		t.Errorf("ValidateAndExpose() = %q, want %q", got, want)
	}
	if data, err := p.ReadFile(); err != nil || string(data) != "safe" {
		t.Fatalf("ReadFile() = %q, %v; want %q", data, err, "safe")
	}
}

func TestSwappedJunctionIsCaughtAtUse(t *testing.T) {
	f := testutil.NewFixture(t)
	testutil.MustWriteFile(t, f.Outside+`\safe.txt`, "secret")
	p := testutil.MustJoin(t, f.SB, "data", "safe.txt")

	if err := testutil.MustJoin(t, f.SB, "data").RemoveAll(); err != nil {
		t.Fatal(err)
	}
	testutil.Junction(t, f.Outside, f.In("data"))

	if data, err := p.ReadFile(); err == nil {
		t.Fatalf("ReadFile() through swapped junction returned %q", data)
	}
}
