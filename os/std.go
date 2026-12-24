package os

import (
	"io/fs"
	stdos "os"
)

// Re-exports of the path-independent parts of the standard os package, so
// that file-handling code keeps compiling after its import is switched to
// this package. Each identifier is the standard one, not a copy: values
// compare equal and errors match with errors.Is.

// Types.
type (
	File      = stdos.File
	FileInfo  = fs.FileInfo
	FileMode  = fs.FileMode
	DirEntry  = fs.DirEntry
	PathError = fs.PathError
	LinkError = stdos.LinkError
)

// Flags to [OpenFile].
const (
	O_RDONLY = stdos.O_RDONLY
	O_WRONLY = stdos.O_WRONLY
	O_RDWR   = stdos.O_RDWR
	O_APPEND = stdos.O_APPEND
	O_CREATE = stdos.O_CREATE
	O_EXCL   = stdos.O_EXCL
	O_SYNC   = stdos.O_SYNC
	O_TRUNC  = stdos.O_TRUNC
)

// File mode bits.
const (
	ModeDir        = fs.ModeDir
	ModeAppend     = fs.ModeAppend
	ModeExclusive  = fs.ModeExclusive
	ModeTemporary  = fs.ModeTemporary
	ModeSymlink    = fs.ModeSymlink
	ModeDevice     = fs.ModeDevice
	ModeNamedPipe  = fs.ModeNamedPipe
	ModeSocket     = fs.ModeSocket
	ModeSetuid     = fs.ModeSetuid
	ModeSetgid     = fs.ModeSetgid
	ModeCharDevice = fs.ModeCharDevice
	ModeSticky     = fs.ModeSticky
	ModeIrregular  = fs.ModeIrregular
	ModeType       = fs.ModeType
	ModePerm       = fs.ModePerm
)

// Portable analogs of some common system call errors.
var (
	ErrInvalid    = fs.ErrInvalid
	ErrPermission = fs.ErrPermission
	ErrExist      = fs.ErrExist
	ErrNotExist   = fs.ErrNotExist
	ErrClosed     = fs.ErrClosed
)

// Standard input, output and error, the same *File values as in the
// standard package.
var (
	Stdin  = stdos.Stdin
	Stdout = stdos.Stdout
	Stderr = stdos.Stderr
)

// IsExist reports whether err is known to report that a file or directory
// already exists, as [os.IsExist] does. New code should use
// errors.Is(err, ErrExist).
func IsExist(err error) bool { return stdos.IsExist(err) }

// IsNotExist reports whether err is known to report that a file or
// directory does not exist, as [os.IsNotExist] does. New code should use
// errors.Is(err, ErrNotExist).
func IsNotExist(err error) bool { return stdos.IsNotExist(err) }

// IsPermission reports whether err is known to report that permission is
// denied, as [os.IsPermission] does. New code should use
// errors.Is(err, ErrPermission).
func IsPermission(err error) bool { return stdos.IsPermission(err) }

// Getenv retrieves the value of the environment variable named by key, as
// [os.Getenv] does.
func Getenv(key string) string { return stdos.Getenv(key) }

// LookupEnv retrieves the value of the environment variable named by key
// and reports whether it is present, as [os.LookupEnv] does.
func LookupEnv(key string) (string, bool) { return stdos.LookupEnv(key) }

// Exit causes the current program to exit with the given status code, as
// [os.Exit] does.
func Exit(code int) { stdos.Exit(code) }
