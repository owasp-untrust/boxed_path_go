package core

import (
	"errors"

	"github.com/owasp-untrust/boxed_path_go/internal/resolver"
)

// Sentinel errors. They are always wrapped in an [*Error], so callers test
// for them with [errors.Is].
var (
	// ErrEscapesSandbox reports that a path resolves, lexically or through a
	// symbolic link, to a location outside its sandbox.
	ErrEscapesSandbox = resolver.ErrEscapesSandbox

	// ErrSymlinkLimit reports that resolving a path required following more
	// symbolic links than the sandbox permits.
	ErrSymlinkLimit = resolver.ErrSymlinkLimit

	// ErrInvalidPath reports a malformed path, such as one that contains a
	// NUL byte, an absolute element passed to a join, or the zero Path.
	ErrInvalidPath = errors.New("invalid path")

	// ErrCrossSandbox reports that a Path was used with a sandbox other than
	// the one it belongs to.
	ErrCrossSandbox = errors.New("path belongs to a different sandbox")

	// ErrSandboxRoot reports an attempt to remove or rename the sandbox root
	// itself.
	ErrSandboxRoot = errors.New("operation not permitted on sandbox root")
)

// Error records a failed sandbox operation.
//
// Path holds the caller-supplied path as given to the failing operation, or
// the sandbox-relative form of a Path. It deliberately never contains the
// sandbox's location on the host file system, so an Error is safe to log or
// return to an untrusted client without disclosing the host's directory
// layout.
type Error struct {
	Op   string // operation that failed, e.g. "join" or "readfile"
	Path string // caller-supplied or sandbox-relative path
	Err  error  // underlying cause
}

// Error implements the error interface.
func (e *Error) Error() string {
	return "boxedpath: " + e.Op + " " + e.Path + ": " + e.Err.Error()
}

// Unwrap returns the underlying cause, for use with [errors.Is] and
// [errors.As].
func (e *Error) Unwrap() error { return e.Err }
