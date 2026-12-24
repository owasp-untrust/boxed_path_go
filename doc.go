// Package boxedpath confines file system paths to a sandbox directory,
// defending against path traversal and symbolic link jailbreak attacks.
//
// It is the Go member of the OWASP untrust BoxedPath family, alongside the
// C#, C++, Java, JavaScript and Python implementations.
//
// # The problem
//
// Building a path from untrusted input with [path/filepath.Join] does not
// confine it:
//
//	filepath.Join("/srv/uploads", "../../etc/passwd") // "/etc/passwd"
//
// Even a lexically clean path can escape through a symbolic link that an
// attacker planted inside the directory, and a path that was checked can be
// swapped for a link before it is used (a time-of-check/time-of-use race).
// [os.Root] confines single operations, but its paths are still strings,
// indistinguishable from unconfined ones.
//
// # The solution
//
// BoxedPath replaces the two standard packages involved:
//
//   - A [Sandbox] takes the place of [path/filepath]. It designates a trusted
//     root directory, and its methods build and manipulate [Path] values:
//     filepath.Join(root, name) becomes sb.Join(root, name), and
//     filepath.Dir(p) becomes sb.Dir(p). They accept Paths and strings alike
//     (see [PathInput]).
//   - Package [github.com/owasp-untrust/boxed_path_go/os], whose package name
//     is os, takes the place of [os] for file operations. Its functions keep
//     their standard names and signatures but accept only a Path, so after
//     switching the import an unconfined string path no longer compiles.
//
// Like filepath, path manipulation is lexical and never fails. A problem
// such as a ".." that climbs out of the sandbox is detected at once and
// recorded in the Path, which stays invalid through further manipulation;
// it is reported by Path.Err and by every file operation. Each file
// operation then resolves symbolic links component by component and, under
// the default [Disallow] policy, performs the access through an [os.Root],
// so the kernel enforces the boundary at the moment of access.
//
// # Usage
//
//	sb, err := boxedpath.New("/srv/uploads")
//	if err != nil {
//		return err
//	}
//	defer sb.Close()
//
//	p := sb.Join(sb.Root(), userSuppliedName)
//	if err := os.MkdirAll(sb.Dir(p), 0o750); err != nil {
//		return err // wraps ErrEscapesSandbox for "../../etc/passwd"
//	}
//	return os.WriteFile(p, data, 0o640)
//
// Failures caused by the sandbox are reported as [*Error] values that wrap
// one of the sentinel errors [ErrEscapesSandbox], [ErrSymlinkLimit],
// [ErrInvalidPath], [ErrCrossSandbox] or [ErrSandboxRoot]; test for them
// with [errors.Is].
//
// # Lifecycle
//
// There is no default sandbox: each security boundary is created
// explicitly, and any number may coexist. A Sandbox holds an open directory
// handle and must be closed, either with Close or by using [WithSandbox].
// Every Path belongs to exactly one sandbox, and operations refuse to mix
// sandboxes ([ErrCrossSandbox]).
//
// # Information hiding
//
// A Path's String method masks the sandbox location ("[SANDBOX_ROOT]/a/b"),
// and errors name files only by their sandbox-relative path, so neither
// discloses the host's directory layout when logged or returned to a
// client. No public API returns a host path; the privileged access used by
// the os package lives in an internal package that code outside this module
// cannot import.
//
// # Limitations
//
// The sandbox root itself is trusted. Like [os.Root], the package does not
// prevent crossing file system boundaries, bind mounts, or access to device
// files and /proc entries placed inside the sandbox. Hard links cannot be
// detected, because a hard link is indistinguishable from the file itself.
// The [UncheckedSymlinks] policy provides lexical protection only.
package boxedpath
