package os

import (
	"time"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/internal/core"
)

// Open opens the named file for reading, as [os.Open] does.
func Open(name boxedpath.Path) (*File, error) {
	return OpenFile(name, O_RDONLY, 0)
}

// Create creates or truncates the named file, as [os.Create] does.
func Create(name boxedpath.Path) (*File, error) {
	return OpenFile(name, O_RDWR|O_CREATE|O_TRUNC, 0o666)
}

// OpenFile opens the named file with the given flag and permissions, as
// [os.OpenFile] does. The returned file's Name method reports the path
// relative to the sandbox root.
func OpenFile(name boxedpath.Path, flag int, perm FileMode) (*File, error) {
	b, target, err := core.Target("open", name, true)
	if err != nil {
		return nil, err
	}
	return b.OpenFile(target, flag, perm)
}

// ReadFile reads the named file and returns its contents, as [os.ReadFile]
// does.
func ReadFile(name boxedpath.Path) ([]byte, error) {
	b, target, err := core.Target("readfile", name, true)
	if err != nil {
		return nil, err
	}
	return b.ReadFile(target)
}

// WriteFile writes data to the named file, creating it with permissions
// perm (before umask) if necessary, as [os.WriteFile] does.
func WriteFile(name boxedpath.Path, data []byte, perm FileMode) error {
	b, target, err := core.Target("writefile", name, true)
	if err != nil {
		return err
	}
	return b.WriteFile(target, data, perm)
}

// Stat returns a [FileInfo] describing the named file, following symbolic
// links, as [os.Stat] does.
func Stat(name boxedpath.Path) (FileInfo, error) {
	b, target, err := core.Target("stat", name, true)
	if err != nil {
		return nil, err
	}
	return b.Stat(target)
}

// Lstat returns a [FileInfo] describing the named file without following a
// symbolic link in the final element, as [os.Lstat] does.
func Lstat(name boxedpath.Path) (FileInfo, error) {
	b, target, err := core.Target("lstat", name, false)
	if err != nil {
		return nil, err
	}
	return b.Lstat(target)
}

// Chmod changes the mode of the named file, as [os.Chmod] does.
func Chmod(name boxedpath.Path, mode FileMode) error {
	b, target, err := core.Target("chmod", name, true)
	if err != nil {
		return err
	}
	return b.Chmod(target, mode)
}

// Chtimes changes the access and modification times of the named file, as
// [os.Chtimes] does.
func Chtimes(name boxedpath.Path, atime, mtime time.Time) error {
	b, target, err := core.Target("chtimes", name, true)
	if err != nil {
		return err
	}
	return b.Chtimes(target, atime, mtime)
}

// Remove removes the named file or empty directory, as [os.Remove] does. A
// symbolic link in the final element is removed itself, not its target.
// Removing the sandbox root fails with [boxedpath.ErrSandboxRoot].
func Remove(name boxedpath.Path) error {
	b, target, err := core.MutableTarget("remove", name)
	if err != nil {
		return err
	}
	return b.Remove(target)
}

// RemoveAll removes the named file or directory and everything it
// contains, as [os.RemoveAll] does. Symbolic links inside it are removed,
// never followed. Removing the sandbox root fails with
// [boxedpath.ErrSandboxRoot].
func RemoveAll(name boxedpath.Path) error {
	b, target, err := core.MutableTarget("removeall", name)
	if err != nil {
		return err
	}
	return b.RemoveAll(target)
}

// Rename renames oldpath to newpath, as [os.Rename] does. Both must belong
// to the same sandbox, or Rename fails with [boxedpath.ErrCrossSandbox];
// neither may be the sandbox root.
func Rename(oldpath, newpath boxedpath.Path) error {
	const op = "rename"

	b, oldName, err := core.MutableTarget(op, oldpath)
	if err != nil {
		return err
	}
	if !core.SameSandbox(oldpath, newpath) {
		if err := newpath.Err(); err != nil {
			return err
		}
		return &boxedpath.Error{Op: op, Path: newpath.String(), Err: boxedpath.ErrCrossSandbox}
	}
	_, newName, err := core.MutableTarget(op, newpath)
	if err != nil {
		return err
	}
	return b.Rename(oldName, newName)
}
