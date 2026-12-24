package backend_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-untrust/boxed_path_go/internal/backend"
)

func TestDirOperations(t *testing.T) {
	root := t.TempDir()
	d := backend.Dir(root)

	if err := d.MkdirAll(filepath.Join("a", "b"), 0o755); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := d.Mkdir("c", 0o755); err != nil {
		t.Fatalf("Mkdir error = %v", err)
	}
	name := filepath.Join("a", "f.txt")
	if err := d.WriteFile(name, []byte("hi"), 0o644); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	if data, err := d.ReadFile(name); err != nil || string(data) != "hi" {
		t.Fatalf("ReadFile = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(root, name)); err != nil {
		t.Fatalf("file not created beneath the directory: %v", err)
	}
	for _, stat := range []func(string) (fs.FileInfo, error){d.Stat, d.Lstat} {
		if info, err := stat(name); err != nil || info.Size() != 2 {
			t.Fatalf("stat = %v, %v; want size 2", info, err)
		}
	}
	if err := d.Chmod(name, 0o600); err != nil {
		t.Fatalf("Chmod error = %v", err)
	}
	f, err := d.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile error = %v", err)
	}
	f.Close()
	if err := d.Rename(name, "g.txt"); err != nil {
		t.Fatalf("Rename error = %v", err)
	}
	if _, err := fs.Stat(d.FS(), "g.txt"); err != nil {
		t.Fatalf("FS Stat error = %v", err)
	}
	if err := d.Remove("g.txt"); err != nil {
		t.Fatalf("Remove error = %v", err)
	}
	if err := d.RemoveAll("a"); err != nil {
		t.Fatalf("RemoveAll error = %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close error = %v", err)
	}
}

func TestDirMasksHostPath(t *testing.T) {
	root := t.TempDir()
	d := backend.Dir(root)

	errs := []error{
		func() error { _, err := d.ReadFile("missing"); return err }(),
		func() error { _, err := d.Stat("missing"); return err }(),
		d.Remove("missing"),
		d.Rename("missing", "other"),
	}
	for _, err := range errs {
		if err == nil {
			t.Fatal("operation on a missing file succeeded")
		}
		if strings.Contains(err.Error(), root) {
			t.Errorf("error %q discloses the host directory", err)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("error %q does not wrap fs.ErrNotExist", err)
		}
	}
}
