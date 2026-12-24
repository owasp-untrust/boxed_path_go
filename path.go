package boxedpath

import (
	"path/filepath"
	"strings"

	"github.com/owasp-untrust/boxed_path_go/internal/lexical"
)

// rootToken is the placeholder that [Path.String] prints in place of the
// sandbox's location on the host.
const rootToken = "[SANDBOX_ROOT]"

// Path is an immutable path that is confined to a [Sandbox].
//
// Every Path was validated when it was created: it lies lexically inside its
// sandbox and, under the [Disallow] policy, all symbolic links along it
// resolved to locations inside the sandbox at that time. Because the file
// system can change afterwards, every file operation on a Path validates it
// again immediately before use.
//
// Paths are small values, meant to be passed and stored by value. Two Paths
// are equal under == exactly when they belong to the same Sandbox and have
// the same cleaned, sandbox-relative form. The zero Path is not valid;
// obtain Paths from [Sandbox.Root], [Sandbox.Join] or [Sandbox.Of].
type Path struct {
	sb  *Sandbox
	rel string // cleaned, sandbox-relative, using OS separators; "." is the root
}

// Sandbox returns the sandbox the path belongs to.
func (p Path) Sandbox() *Sandbox { return p.sb }

// IsRoot reports whether p is the sandbox root.
func (p Path) IsRoot() bool { return p.rel == "." }

// Rel returns p relative to the sandbox root, using the operating system's
// path separator. The root is reported as ".". The result discloses nothing
// about the host file system and is safe to show to users.
func (p Path) Rel() string { return p.rel }

// String returns a masked representation of p that is safe to log: the
// sandbox location is replaced by "[SANDBOX_ROOT]", for example
// "[SANDBOX_ROOT]/docs/report.txt". Elements are separated by '/' on every
// operating system, so the output is the same wherever it is produced. The
// zero Path yields "".
func (p Path) String() string {
	switch {
	case p.sb == nil:
		return ""
	case p.IsRoot():
		return rootToken
	default:
		return rootToken + "/" + filepath.ToSlash(p.rel)
	}
}

// Join joins any number of path elements onto p and returns the resulting
// Path. Empty elements are ignored.
//
// The elements are typically untrusted input. Join fails with an error
// wrapping:
//   - [ErrInvalidPath] if an element contains a NUL byte or is absolute or
//     otherwise rooted, or, on Windows, if the result names a reserved
//     device such as NUL or contains a ':';
//   - [ErrEscapesSandbox] if the result, after lexical cleaning, lies
//     outside the sandbox, or if under [Disallow] a symbolic link along it
//     resolves outside the sandbox;
//   - [ErrSymlinkLimit] if resolving the result follows too many links.
//
// Like [filepath.Join], Join processes ".." lexically, so "a/link/../b" is
// treated as "a/b" whatever "a/link" points to.
func (p Path) Join(elem ...string) (Path, error) {
	const op = "join"

	input := filepath.Join(append([]string{p.rel}, elem...)...)
	if p.sb == nil {
		return Path{}, &Error{Op: op, Path: input, Err: ErrInvalidPath}
	}
	for _, e := range elem {
		if strings.ContainsRune(e, 0) || lexical.IsRooted(e) {
			return Path{}, &Error{Op: op, Path: input, Err: ErrInvalidPath}
		}
	}
	return p.sb.newPath(op, input, input)
}

// Parent returns the directory containing p. The parent of the sandbox root
// is the root itself, mirroring [filepath.Dir] at a file system root, so
// Parent can never leave the sandbox.
func (p Path) Parent() Path {
	return Path{sb: p.sb, rel: filepath.Dir(p.rel)}
}

// Base returns the last element of p, as [filepath.Base] does. The root
// yields ".".
func (p Path) Base() string { return filepath.Base(p.rel) }

// Ext returns the file name extension of p, as [filepath.Ext] does.
func (p Path) Ext() string { return filepath.Ext(p.rel) }

// WithExt returns p with its extension replaced by ext, which should be
// empty or begin with a dot. It fails with an error wrapping
// [ErrSandboxRoot] for the root, with [ErrInvalidPath] if ext contains a
// path separator, and otherwise validates the result as [Path.Join] does.
func (p Path) WithExt(ext string) (Path, error) {
	const op = "withext"

	if p.sb == nil {
		return Path{}, &Error{Op: op, Path: p.rel, Err: ErrInvalidPath}
	}
	if p.IsRoot() {
		return Path{}, &Error{Op: op, Path: p.rel, Err: ErrSandboxRoot}
	}
	if strings.ContainsFunc(ext, lexical.IsSeparator) {
		return Path{}, &Error{Op: op, Path: p.rel + ext, Err: ErrInvalidPath}
	}
	return p.Parent().Join(strings.TrimSuffix(p.Base(), p.Ext()) + ext)
}

// Parts returns the elements of p relative to the sandbox root. The root has
// no elements.
func (p Path) Parts() []string {
	if p.IsRoot() {
		return nil
	}
	return lexical.Split(p.rel)
}

// ValidateAndExpose validates p against the current state of the file system
// and returns the physical host path it designates, with symbolic links
// resolved under [Disallow].
//
// It exists for interoperating with APIs that accept only a string path. The
// result is outside the protection of this package: use it immediately and
// do not store it, because the file system can change between this call and
// the use of the string. Prefer the file operation methods on Path, which
// are race-resistant under [Disallow].
func (p Path) ValidateAndExpose() (string, error) {
	const op = "expose"

	if p.sb == nil {
		return "", &Error{Op: op, Err: ErrInvalidPath}
	}
	if p.sb.cfg.policy != Disallow {
		return filepath.Join(p.sb.res.AbsRoot, p.rel), nil
	}
	resolved, err := p.sb.res.Resolve(p.rel)
	if err != nil {
		return "", &Error{Op: op, Path: p.rel, Err: err}
	}
	return filepath.Join(p.sb.res.RealRoot, resolved), nil
}

// UnsafeString returns the host path of p, the sandbox root joined with
// [Path.Rel], without any validation. Symbolic links may have been changed
// since p was created to point outside the sandbox. As its name says, it is
// unsafe for file access; it is intended for diagnostics by trusted code.
func (p Path) UnsafeString() string {
	if p.sb == nil {
		return ""
	}
	return filepath.Join(p.sb.res.AbsRoot, p.rel)
}
