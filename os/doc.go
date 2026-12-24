// Package os is a sandboxed replacement for the file system operations of
// the standard [os] package. Its functions have the same names and
// signatures as their standard counterparts, except that every path is a
// [boxedpath.Path] instead of a string:
//
//	import "github.com/owasp-untrust/boxed_path_go/os"
//
//	data, err := os.ReadFile(p) // p is a boxedpath.Path
//
// Migrating code is therefore mostly a matter of changing the import, after
// which any remaining use of an unconfined string path is a compile-time
// error. The package also re-exports the path-independent parts of the
// standard package that file-handling code commonly needs, such as [File],
// the O_* flags, [ErrNotExist] and [IsNotExist]; it is not a complete
// replacement, so code that needs other standard os functions imports the
// standard package under another name:
//
//	import stdos "os"
//
// # Enforcement
//
// Every function first reports the error recorded in an invalid Path, then
// validates the Path against the current state of the file system, and
// finally performs the operation through the Path's sandbox. Under the
// [boxedpath.Disallow] policy that is an [os.Root], so the kernel enforces
// the boundary at the moment of access and a symbolic link swapped in after
// validation still cannot lead outside the sandbox.
//
// Errors caused by the sandbox are [*boxedpath.Error] values wrapping one of
// the boxedpath sentinel errors. Errors from the operating system are
// returned as they are and name files by their sandbox-relative paths, so no
// error discloses the host's directory layout.
package os
