package boxedpath

import (
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/owasp-untrust/boxed_path_go/internal/resolver"
)

// File operations.
//
// Each method below validates the path again against the current state of
// the file system and then performs the operation through the sandbox's
// backend. Under the Disallow policy the backend is an os.Root, so the
// kernel enforces the boundary once more at the moment of access: a symbolic
// link swapped in after validation still cannot lead outside the sandbox.
//
// Errors from the operating system are returned as they are, and refer to
// files by their sandbox-relative names. Validation failures are returned
// as *Error.

// Open opens the file for reading, as [os.Open] does.
func (p Path) Open() (*os.File, error) {
	return p.OpenFile(os.O_RDONLY, 0)
}

// Create creates or truncates the file, as [os.Create] does.
func (p Path) Create() (*os.File, error) {
	return p.OpenFile(os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
}

// OpenFile opens the file with the given flag and permissions, as
// [os.OpenFile] does.
func (p Path) OpenFile(flag int, perm fs.FileMode) (*os.File, error) {
	name, err := p.target("open", true)
	if err != nil {
		return nil, err
	}
	return p.sb.backend.OpenFile(name, flag, perm)
}

// ReadFile reads the whole file, as [os.ReadFile] does.
func (p Path) ReadFile() ([]byte, error) {
	name, err := p.target("readfile", true)
	if err != nil {
		return nil, err
	}
	return p.sb.backend.ReadFile(name)
}

// WriteFile writes data to the file, creating it with permissions perm
// (before umask) if necessary, as [os.WriteFile] does.
func (p Path) WriteFile(data []byte, perm fs.FileMode) error {
	name, err := p.target("writefile", true)
	if err != nil {
		return err
	}
	return p.sb.backend.WriteFile(name, data, perm)
}

// Stat returns information about the file, following symbolic links, as
// [os.Stat] does.
func (p Path) Stat() (fs.FileInfo, error) {
	name, err := p.target("stat", true)
	if err != nil {
		return nil, err
	}
	return p.sb.backend.Stat(name)
}

// Lstat returns information about the file without following a symbolic
// link in the final element, as [os.Lstat] does.
func (p Path) Lstat() (fs.FileInfo, error) {
	name, err := p.target("lstat", false)
	if err != nil {
		return nil, err
	}
	return p.sb.backend.Lstat(name)
}

// Exists reports whether the file exists. It returns a non-nil error only
// when existence cannot be determined, for example because validation
// failed or permission was denied.
func (p Path) Exists() (bool, error) {
	_, err := p.Stat()
	switch {
	case err == nil:
		return true, nil
	case resolver.IsNotExist(err):
		return false, nil
	default:
		return false, err
	}
}

// Mkdir creates the directory, as [os.Mkdir] does.
func (p Path) Mkdir(perm fs.FileMode) error {
	name, err := p.target("mkdir", true)
	if err != nil {
		return err
	}
	return p.sb.backend.Mkdir(name, perm)
}

// MkdirAll creates the directory along with any missing parents, as
// [os.MkdirAll] does.
func (p Path) MkdirAll(perm fs.FileMode) error {
	name, err := p.target("mkdirall", true)
	if err != nil {
		return err
	}
	return p.sb.backend.MkdirAll(name, perm)
}

// ReadDir reads the directory and returns its entries sorted by name, as
// [os.ReadDir] does. Use [Path.Join] with an entry's name to obtain the
// entry's Path.
func (p Path) ReadDir() ([]fs.DirEntry, error) {
	f, err := p.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entries, err := f.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	return entries, err
}

// Chmod changes the mode of the file, as [os.Chmod] does.
func (p Path) Chmod(mode fs.FileMode) error {
	name, err := p.target("chmod", true)
	if err != nil {
		return err
	}
	return p.sb.backend.Chmod(name, mode)
}

// Remove removes the file or empty directory, as [os.Remove] does. A
// symbolic link in the final element is removed itself, not its target.
// Removing the sandbox root fails with [ErrSandboxRoot].
func (p Path) Remove() error {
	name, err := p.mutableTarget("remove")
	if err != nil {
		return err
	}
	return p.sb.backend.Remove(name)
}

// RemoveAll removes the file or directory and everything it contains, as
// [os.RemoveAll] does. Symbolic links inside it are removed, never
// followed. Removing the sandbox root fails with [ErrSandboxRoot].
func (p Path) RemoveAll() error {
	name, err := p.mutableTarget("removeall")
	if err != nil {
		return err
	}
	return p.sb.backend.RemoveAll(name)
}

// Rename renames p to newPath, as [os.Rename] does. Both paths must belong
// to the same sandbox, and neither may be the sandbox root.
func (p Path) Rename(newPath Path) error {
	const op = "rename"

	if p.sb != nil && newPath.sb != p.sb {
		return &Error{Op: op, Path: newPath.rel, Err: ErrInvalidPath}
	}
	oldName, err := p.mutableTarget(op)
	if err != nil {
		return err
	}
	newName, err := newPath.mutableTarget(op)
	if err != nil {
		return err
	}
	return p.sb.backend.Rename(oldName, newName)
}

// target validates p for use by operation op and returns the name to pass
// to the backend. If follow is false, a symbolic link in the final element
// is left unresolved so that the operation acts on the link itself.
func (p Path) target(op string, follow bool) (string, error) {
	if p.sb == nil {
		return "", &Error{Op: op, Err: ErrInvalidPath}
	}
	if p.sb.closed.Load() {
		return "", &Error{Op: op, Path: p.rel, Err: os.ErrClosed}
	}
	if p.sb.cfg.policy != Disallow {
		return p.rel, nil
	}

	resolve := p.sb.res.ResolveParent
	if follow {
		resolve = p.sb.res.Resolve
	}
	name, err := resolve(p.rel)
	if err != nil {
		return "", &Error{Op: op, Path: p.rel, Err: err}
	}
	return name, nil
}

// mutableTarget is target for operations that remove or replace their
// final element. They never follow a link in that element and are refused
// on the sandbox root.
func (p Path) mutableTarget(op string) (string, error) {
	if p.sb != nil && p.IsRoot() {
		return "", &Error{Op: op, Path: p.rel, Err: ErrSandboxRoot}
	}
	return p.target(op, false)
}
