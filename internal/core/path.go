package core

import "path/filepath"

// Masks printed by [Path.String] in place of host locations.
const (
	rootToken    = "[SANDBOX_ROOT]"
	invalidToken = "[INVALID_PATH]"
)

// PathInput is the set of types the path manipulation methods of a Sandbox
// accept: a Path of that sandbox, or a string interpreted relative to the
// sandbox root.
type PathInput interface {
	string | Path
}

// Path is an immutable path expression bound to exactly one Sandbox.
//
// A Path is not necessarily a validated file system location. Path
// manipulation, like [path/filepath], is lexical and never fails: problems
// detected while building a Path, such as a ".." that climbs out of the
// sandbox, are recorded in the Path and reported by [Path.Err] and by every
// file operation that receives it. An invalid Path stays invalid through
// all further manipulation.
//
// Every file operation then validates the Path against the current state of
// the file system, including symbolic links, immediately before access, and
// under the [Disallow] policy performs the access through an [os.Root].
//
// Paths are small values, meant to be passed and stored by value. Two valid
// Paths are equal under == exactly when they belong to the same Sandbox and
// have the same cleaned, sandbox-relative form. Paths cannot be constructed
// from strings except through a Sandbox; the zero Path is invalid.
type Path struct {
	sb  *Sandbox
	rel string // cleaned, sandbox-relative, OS separators; "." is the root; "" if err != nil
	err error  // *Error recorded at construction; nil for a valid Path
}

// Sandbox returns the sandbox the path belongs to, or nil for the zero
// Path.
func (p Path) Sandbox() *Sandbox { return p.sb }

// Err returns the error recorded when p was built, or nil if p is valid.
// The zero Path reports an error wrapping [ErrInvalidPath].
//
// Checking Err is optional: every file operation reports the same error.
// It is useful to reject bad input early, for example to answer an HTTP
// request with 400 Bad Request.
func (p Path) Err() error {
	switch {
	case p.err != nil:
		return p.err
	case p.sb == nil:
		return &Error{Op: "use", Err: ErrInvalidPath}
	default:
		return nil
	}
}

// IsRoot reports whether p is the root of its sandbox.
func (p Path) IsRoot() bool { return p.valid() && p.rel == "." }

// String returns a masked representation of p that is safe to log: the
// sandbox location is replaced by "[SANDBOX_ROOT]", for example
// "[SANDBOX_ROOT]/docs/report.txt". Elements are separated by '/' on every
// operating system. An invalid Path yields "[INVALID_PATH]"; use
// [Path.Err] to learn why.
func (p Path) String() string {
	switch {
	case !p.valid():
		return invalidToken
	case p.rel == ".":
		return rootToken
	default:
		return rootToken + "/" + filepath.ToSlash(p.rel)
	}
}

// valid reports whether p is a usable, error-free Path.
func (p Path) valid() bool { return p.sb != nil && p.err == nil }
