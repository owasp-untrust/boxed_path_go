// Package backend defines the file operations a boxedpath sandbox performs
// on names relative to its root, and the implementation used when symbolic
// links are not checked.
package backend

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Backend performs file operations on names relative to a sandbox root.
//
// Under the Disallow policy the backend is an *os.Root, which enforces the
// sandbox boundary in the kernel at the moment of access. Under
// UncheckedSymlinks it is a [Dir].
type Backend interface {
	OpenFile(name string, flag int, perm fs.FileMode) (*os.File, error)
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte, perm fs.FileMode) error
	Stat(name string) (fs.FileInfo, error)
	Lstat(name string) (fs.FileInfo, error)
	Mkdir(name string, perm fs.FileMode) error
	MkdirAll(name string, perm fs.FileMode) error
	Remove(name string) error
	RemoveAll(name string) error
	Rename(oldname, newname string) error
	Chmod(name string, mode fs.FileMode) error
	Chtimes(name string, atime, mtime time.Time) error
	FS() fs.FS
	Close() error
}

var (
	_ Backend = (*os.Root)(nil)
	_ Backend = Dir("")
)

// Dir is a Backend that accesses files beneath the directory it names
// through the os package. It confines nothing by itself: callers must pass
// only names already validated as local.
//
// Paths in returned errors are rewritten to the relative names that were
// passed in, so that the host location of the directory is not disclosed.
type Dir string

func (d Dir) abs(name string) string { return filepath.Join(string(d), name) }

// OpenFile implements [Backend].
func (d Dir) OpenFile(name string, flag int, perm fs.FileMode) (*os.File, error) {
	f, err := os.OpenFile(d.abs(name), flag, perm)
	return f, maskPath(err, name)
}

// ReadFile implements [Backend].
func (d Dir) ReadFile(name string) ([]byte, error) {
	data, err := os.ReadFile(d.abs(name))
	return data, maskPath(err, name)
}

// WriteFile implements [Backend].
func (d Dir) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return maskPath(os.WriteFile(d.abs(name), data, perm), name)
}

// Stat implements [Backend].
func (d Dir) Stat(name string) (fs.FileInfo, error) {
	info, err := os.Stat(d.abs(name))
	return info, maskPath(err, name)
}

// Lstat implements [Backend].
func (d Dir) Lstat(name string) (fs.FileInfo, error) {
	info, err := os.Lstat(d.abs(name))
	return info, maskPath(err, name)
}

// Mkdir implements [Backend].
func (d Dir) Mkdir(name string, perm fs.FileMode) error {
	return maskPath(os.Mkdir(d.abs(name), perm), name)
}

// MkdirAll implements [Backend].
func (d Dir) MkdirAll(name string, perm fs.FileMode) error {
	return maskPath(os.MkdirAll(d.abs(name), perm), name)
}

// Remove implements [Backend].
func (d Dir) Remove(name string) error {
	return maskPath(os.Remove(d.abs(name)), name)
}

// RemoveAll implements [Backend].
func (d Dir) RemoveAll(name string) error {
	return maskPath(os.RemoveAll(d.abs(name)), name)
}

// Rename implements [Backend].
func (d Dir) Rename(oldname, newname string) error {
	err := os.Rename(d.abs(oldname), d.abs(newname))
	if le, ok := errors.AsType[*os.LinkError](err); ok {
		le.Old, le.New = oldname, newname
	}
	return err
}

// Chmod implements [Backend].
func (d Dir) Chmod(name string, mode fs.FileMode) error {
	return maskPath(os.Chmod(d.abs(name), mode), name)
}

// Chtimes implements [Backend].
func (d Dir) Chtimes(name string, atime, mtime time.Time) error {
	return maskPath(os.Chtimes(d.abs(name), atime, mtime), name)
}

// FS implements [Backend].
func (d Dir) FS() fs.FS { return os.DirFS(string(d)) }

// Close implements [Backend]. It does nothing.
func (d Dir) Close() error { return nil }

// maskPath replaces the path recorded in a *fs.PathError with name.
func maskPath(err error, name string) error {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		pe.Path = name
	}
	return err
}
