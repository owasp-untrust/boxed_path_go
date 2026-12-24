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
//
// # The solution
//
// A [Sandbox] designates a trusted root directory. Every [Path] obtained
// from it is guaranteed, at creation, to lie inside that root:
//
//   - Lexically: after cleaning, the path never climbs above the root and is
//     never absolute. On Windows, reserved device names (NUL, COM1, ...) and
//     names containing ':' (alternate data streams) are rejected too.
//   - Physically, under the default [Disallow] policy: every symbolic link
//     along the path is resolved component by component, and the walk fails
//     as soon as a link leads outside the root or more than
//     [Sandbox.MaxLinkFollows] links have been followed.
//
// Validation is repeated before every file operation, and under [Disallow]
// the operation itself is carried out through an [os.Root], so the kernel
// enforces the boundary at the moment of access. That closes the race
// between check and use.
//
// # Usage
//
//	sb, err := boxedpath.New("/srv/uploads")
//	if err != nil {
//		return err
//	}
//	defer sb.Close()
//
//	p, err := sb.Join(userSuppliedName) // fails for "../../etc/passwd"
//	if err != nil {
//		return err
//	}
//	data, err := p.ReadFile()
//
// Failures caused by the sandbox are reported as [*Error] values that wrap
// one of the sentinel errors [ErrEscapesSandbox], [ErrSymlinkLimit],
// [ErrInvalidPath] or [ErrSandboxRoot]; test for them with [errors.Is].
//
// # Information hiding
//
// A Path's String method masks the sandbox location ("[SANDBOX_ROOT]/a/b"),
// and errors name files only by their sandbox-relative path, so neither
// discloses the host's directory layout when logged or returned to a
// client. Host paths are available only through the explicitly named
// [Path.ValidateAndExpose] and [Path.UnsafeString].
//
// # Limitations
//
// The sandbox root itself is trusted. Like [os.Root], the package does not
// prevent crossing file system boundaries, bind mounts, or access to device
// files and /proc entries placed inside the sandbox. Hard links cannot be
// detected, because a hard link is indistinguishable from the file itself.
// The [UncheckedSymlinks] policy provides lexical protection only.
package boxedpath
