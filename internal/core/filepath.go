package core

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/owasp-untrust/boxed_path_go/internal/lexical"
)

// Path manipulation.
//
// The methods below mirror the functions of package path/filepath, with the
// sandbox in place of the package qualifier. Each accepts a Path of this
// sandbox or a string (see PathInput). A string is interpreted relative to
// the sandbox root, never relative to the working directory; an absolute
// string is accepted only if it lies inside the sandbox, which eases
// migrating code that already builds absolute paths from the root.
//
// Like their filepath counterparts the methods are lexical and do not fail.
// A problem is recorded in the returned Path and reported when the Path is
// used; see Path.Err.

// Root returns the Path of the sandbox root directory.
func (sb *Sandbox) Root() Path { return Path{sb: sb, rel: "."} }

// Join joins any number of path elements onto base, as [filepath.Join]
// does, and returns the resulting Path. Empty elements are ignored.
//
// The elements are typically untrusted input. The result is invalid, with
// an error wrapping:
//   - [ErrInvalidPath] if base or an element contains a NUL byte, if an
//     element is absolute or otherwise rooted, or, on Windows, if the result
//     names a reserved device such as NUL or contains a ':';
//   - [ErrEscapesSandbox] if base is an absolute string outside the sandbox,
//     or if the result, after lexical cleaning, lies outside the sandbox;
//   - [ErrCrossSandbox] if base is a Path of another sandbox;
//   - the error of base, if base is an invalid Path.
//
// Like [filepath.Join], Join processes ".." lexically, so "a/link/../b" is
// treated as "a/b" whatever "a/link" points to. Symbolic links are checked
// when the Path is used, not here.
func (sb *Sandbox) Join[T PathInput](base T, elem ...string) Path {
	const op = "join"

	rel, text, err := sb.input(base)
	if err != nil {
		if _, inherited := err.(*Error); !inherited {
			err = &Error{Op: op, Path: describe(text, elem), Err: err}
		}
		return sb.invalid(err)
	}
	for _, e := range elem {
		if strings.ContainsRune(e, 0) || lexical.IsRooted(e) {
			return sb.invalid(&Error{Op: op, Path: describe(text, elem), Err: ErrInvalidPath})
		}
	}
	q := sb.local(filepath.Join(append([]string{rel}, elem...)...))
	if q.err != nil {
		q.err = &Error{Op: op, Path: describe(text, elem), Err: q.err}
	}
	return q
}

// Clean returns the shortest Path equivalent to p, as [filepath.Clean]
// does. It is the way to convert a string into a Path when there is nothing
// to join; the result is validated as for [Sandbox.Join].
func (sb *Sandbox) Clean[T PathInput](p T) Path {
	return sb.Join(p)
}

// Dir returns the directory containing p, as [filepath.Dir] does. The
// directory of the sandbox root is the root itself, mirroring filepath.Dir
// at a file system root, so Dir can never leave the sandbox.
func (sb *Sandbox) Dir[T PathInput](p T) Path {
	q := sb.Join(p)
	if q.err != nil {
		return q
	}
	return Path{sb: sb, rel: filepath.Dir(q.rel)}
}

// Base returns the last element of p, as [filepath.Base] does. The root
// yields "." and an invalid Path yields "".
func (sb *Sandbox) Base[T PathInput](p T) string {
	q := sb.Join(p)
	if q.err != nil {
		return ""
	}
	return filepath.Base(q.rel)
}

// Ext returns the file name extension of p, as [filepath.Ext] does. An
// invalid Path yields "".
func (sb *Sandbox) Ext[T PathInput](p T) string {
	q := sb.Join(p)
	if q.err != nil {
		return ""
	}
	return filepath.Ext(q.rel)
}

// Split splits p into its directory and its last element, as
// [filepath.Split] does, so that sb.Join(dir, file) is equivalent to p. The
// root splits into the root and "". An invalid Path splits into itself and
// "".
func (sb *Sandbox) Split[T PathInput](p T) (dir Path, file string) {
	q := sb.Join(p)
	if q.err != nil || q.rel == "." {
		return q, ""
	}
	return Path{sb: sb, rel: filepath.Dir(q.rel)}, filepath.Base(q.rel)
}

// Rel returns a relative path that is lexically equivalent to target when
// joined to base, as [filepath.Rel] does. The result is a relative path
// expression, not a location, and is therefore a string; it may begin with
// "..". Rel fails if base or target is invalid.
func (sb *Sandbox) Rel[B, T PathInput](base B, target T) (string, error) {
	b, t := sb.Join(base), sb.Join(target)
	if err := b.Err(); err != nil {
		return "", err
	}
	if err := t.Err(); err != nil {
		return "", err
	}
	return filepath.Rel(b.rel, t.rel)
}

// WalkDir walks the file tree rooted at root, calling fn for each file or
// directory in the tree, including root, as [filepath.WalkDir] does. The
// Paths passed to fn belong to the sandbox and are built on root, so they
// keep the caller's spelling even if root is reached through a symbolic
// link. WalkDir does not follow symbolic links found in the tree.
//
// If root is invalid or cannot be validated, WalkDir returns that error
// without calling fn. Under [Disallow] the walk is carried out through the
// sandbox's [os.Root].
func (sb *Sandbox) WalkDir[T PathInput](root T, fn func(p Path, d fs.DirEntry, err error) error) error {
	start := sb.Join(root)
	b, name, err := Target("walkdir", start, true)
	if err != nil {
		return err
	}
	return fs.WalkDir(b.FS(), filepath.ToSlash(name), func(found string, d fs.DirEntry, err error) error {
		sub, rerr := filepath.Rel(name, filepath.FromSlash(found))
		if rerr != nil {
			return rerr // unreachable: fs.WalkDir yields names below its root
		}
		return fn(Path{sb: sb, rel: filepath.Join(start.rel, sub)}, d, err)
	})
}

// input converts a PathInput into a sandbox-relative path, which may still
// need cleaning and validation, and the text to report in errors. It fails
// with the *Error recorded in an invalid Path, which the caller passes on
// unchanged, or with a bare sentinel error for the caller to wrap.
func (sb *Sandbox) input[T PathInput](in T) (rel, text string, err error) {
	switch v := any(in).(type) {
	case Path:
		switch {
		case v.sb == nil:
			return "", "", ErrInvalidPath
		case v.err != nil:
			return "", "", v.err
		case v.sb != sb:
			return "", filepath.ToSlash(v.rel), ErrCrossSandbox
		}
		return v.rel, filepath.ToSlash(v.rel), nil
	case string:
		switch {
		case strings.ContainsRune(v, 0):
			return "", v, ErrInvalidPath
		case v == "":
			return ".", v, nil
		case filepath.IsAbs(v):
			rel, ok := lexical.Within(filepath.Clean(v), sb.res.RealRoot, sb.res.AbsRoot)
			if !ok {
				return "", v, ErrEscapesSandbox
			}
			return rel, v, nil
		case lexical.IsRooted(v):
			// Rooted but not absolute, such as `\dir` or `C:dir` on
			// Windows: its meaning depends on process state.
			return "", v, ErrInvalidPath
		}
		return v, v, nil
	}
	panic("unreachable: PathInput is string | Path")
}

// local cleans rel and returns it as a Path if it is lexically confined to
// the sandbox. Otherwise it returns an invalid Path whose recorded error is
// the bare sentinel, for the caller to wrap.
func (sb *Sandbox) local(rel string) Path {
	rel = filepath.Clean(rel)
	if lexical.Escapes(rel) {
		return sb.invalid(ErrEscapesSandbox)
	}
	if !filepath.IsLocal(rel) {
		// Lexically inside the sandbox, but not a portable local name:
		// on Windows, a reserved device name or a name containing ':'.
		return sb.invalid(ErrInvalidPath)
	}
	return Path{sb: sb, rel: rel}
}

// describe renders a joined input as the caller spelled it, uncleaned, for
// error reporting.
func describe(base string, elem []string) string {
	var b strings.Builder
	b.WriteString(base)
	for _, e := range elem {
		switch {
		case e == "":
		case b.Len() == 0 || b.String() == ".":
			b.Reset()
			b.WriteString(e)
		default:
			if !strings.HasSuffix(b.String(), "/") {
				b.WriteByte('/')
			}
			b.WriteString(e)
		}
	}
	return b.String()
}

// invalid returns an invalid Path of sb recording err.
func (sb *Sandbox) invalid(err error) Path { return Path{sb: sb, err: err} }
