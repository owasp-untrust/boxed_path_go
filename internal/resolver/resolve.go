// Package resolver resolves sandbox-relative paths to their physical
// location, following symbolic links one component at a time and refusing
// any link that leads outside the sandbox.
package resolver

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/owasp-untrust/boxed_path_go/internal/lexical"
)

// Errors reported by [Resolver]. The boxedpath package exports them as
// ErrEscapesSandbox and ErrSymlinkLimit.
var (
	ErrEscapesSandbox = errors.New("path escapes sandbox")
	ErrSymlinkLimit   = errors.New("too many levels of symbolic links")
)

// Resolver resolves paths beneath a sandbox root. Its fields must not be
// changed after first use; a Resolver is then safe for concurrent use.
type Resolver struct {
	// RealRoot is the physical root directory, with every symbolic link
	// resolved. All results are relative to it.
	RealRoot string

	// AbsRoot is the root as supplied by the caller, made absolute. An
	// absolute link target spelled with it is also accepted.
	AbsRoot string

	// MaxLinkFollows is the maximum number of links followed while
	// resolving one path.
	MaxLinkFollows int
}

// Resolve returns the physical location of the cleaned, root-relative path
// rel, relative to RealRoot, with every symbolic link that currently exists
// resolved.
//
// The walk proceeds one component at a time, exactly as the kernel would,
// and keeps the resolved prefix as a list of components beneath the root.
// The prefix can therefore never name a location outside the sandbox: a
// ".." taken from a link target that would climb above the root, or an
// absolute link target outside the root, is reported as ErrEscapesSandbox
// before anything beyond it is inspected. At most MaxLinkFollows links are
// followed in total; one more fails with ErrSymlinkLimit, which also
// terminates link cycles.
//
// Once a component does not exist, nothing beneath it can be a link, so the
// remaining components are applied lexically. This lets callers name files
// and directories that are about to be created.
func (r *Resolver) Resolve(rel string) (string, error) {
	pending := lexical.Split(rel)
	resolved := make([]string, 0, len(pending))
	links := 0

	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]

		switch name {
		case ".":
			continue
		case "..":
			if len(resolved) == 0 {
				return "", ErrEscapesSandbox
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}

		resolved = append(resolved, name)
		full := filepath.Join(r.RealRoot, filepath.Join(resolved...))

		info, err := os.Lstat(full)
		if err != nil {
			if IsNotExist(err) {
				return applyLexically(resolved, pending)
			}
			return "", err
		}
		if !mayBeLink(info) {
			continue
		}

		target, err := os.Readlink(full)
		if err != nil {
			if info.Mode()&fs.ModeSymlink == 0 {
				// A Windows reparse point that is not a link,
				// such as a deduplicated or cloud placeholder file.
				continue
			}
			return "", err
		}

		links++
		if links > r.MaxLinkFollows {
			return "", ErrSymlinkLimit
		}

		// Replace the link with its target. A relative target is
		// interpreted from the link's directory; an absolute one must
		// lie inside the sandbox and restarts the walk at the root.
		resolved = resolved[:len(resolved)-1]
		switch {
		case filepath.IsAbs(target):
			inside, ok := lexical.Within(filepath.Clean(target), r.RealRoot, r.AbsRoot)
			if !ok {
				return "", ErrEscapesSandbox
			}
			resolved = resolved[:0]
			pending = append(lexical.Split(inside), pending...)
		case lexical.IsRooted(target):
			// `\dir` or `C:dir` on Windows: the meaning depends on
			// process state, so it cannot be verified. Fail closed.
			return "", ErrEscapesSandbox
		default:
			pending = append(lexical.Split(target), pending...)
		}
	}
	return lexical.Join(resolved), nil
}

// ResolveParent is like Resolve, but leaves the final component of rel
// unresolved. It serves operations that act on a link itself rather than
// on its target, such as Lstat, Remove and Rename.
func (r *Resolver) ResolveParent(rel string) (string, error) {
	if rel == "." {
		return r.Resolve(rel)
	}
	dir, err := r.Resolve(filepath.Dir(rel))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(rel)), nil
}

// IsNotExist reports whether err means that a path component does not
// exist. ENOTDIR (a non-directory used as a directory) is included: nothing
// can exist beneath such a component.
func IsNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// applyLexically appends the components in pending to resolved, processing
// "." and ".." purely lexically, and returns the joined result. A ".." that
// would climb above the root is reported as ErrEscapesSandbox.
func applyLexically(resolved, pending []string) (string, error) {
	for _, name := range pending {
		switch name {
		case ".":
		case "..":
			if len(resolved) == 0 {
				return "", ErrEscapesSandbox
			}
			resolved = resolved[:len(resolved)-1]
		default:
			resolved = append(resolved, name)
		}
	}
	return lexical.Join(resolved), nil
}

// mayBeLink reports whether info describes a symbolic link or, on Windows,
// a reparse point such as a directory junction, which Go reports as
// irregular and which redirects path resolution just like a link.
func mayBeLink(info fs.FileInfo) bool {
	mode := info.Mode()
	if mode&fs.ModeSymlink != 0 {
		return true
	}
	return runtime.GOOS == "windows" && mode&fs.ModeIrregular != 0
}
