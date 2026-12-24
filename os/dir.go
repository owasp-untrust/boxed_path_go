package os

import (
	"slices"
	"strings"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/core"
)

// Mkdir creates a new directory with the specified name and permission
// bits (before umask), as [os.Mkdir] does.
func Mkdir(name boxedpath.Path, perm FileMode) error {
	b, target, err := core.Target("mkdir", name, true)
	if err != nil {
		return err
	}
	return b.Mkdir(target, perm)
}

// MkdirAll creates a directory named path, along with any necessary
// parents, as [os.MkdirAll] does.
func MkdirAll(path boxedpath.Path, perm FileMode) error {
	b, target, err := core.Target("mkdirall", path, true)
	if err != nil {
		return err
	}
	return b.MkdirAll(target, perm)
}

// ReadDir reads the named directory and returns all its entries sorted by
// file name, as [os.ReadDir] does. Use the sandbox's Join method with an
// entry's name to obtain the entry's Path.
func ReadDir(name boxedpath.Path) ([]DirEntry, error) {
	f, err := Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entries, err := f.ReadDir(-1)
	slices.SortFunc(entries, func(a, b DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	return entries, err
}
