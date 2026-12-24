package boxedpath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/owasp-untrust/boxed_path_go/internal/backend"
	"github.com/owasp-untrust/boxed_path_go/internal/lexical"
	"github.com/owasp-untrust/boxed_path_go/internal/resolver"
)

// errNotDir reports that a sandbox root is not a directory.
var errNotDir = errors.New("not a directory")

// Sandbox is a directory tree that confines every [Path] derived from it.
//
// A Sandbox is created with [New] and must be released with
// [Sandbox.Close]. It is safe for concurrent use by multiple goroutines.
//
// A Sandbox never reveals its location on the host file system through its
// methods, its Paths' String methods, or the errors it returns. The only
// ways to obtain host paths are the explicitly named
// [Path.ValidateAndExpose] and [Path.UnsafeString].
type Sandbox struct {
	cfg     config
	res     resolver.Resolver // holds the absolute and physical roots
	backend backend.Backend
	closed  atomic.Bool
}

// New returns a Sandbox rooted at the directory root, which must already
// exist. A relative root is interpreted relative to the current working
// directory at the time of the call.
//
// The root itself is trusted: symbolic links in root are resolved once, here,
// and the resulting physical directory becomes the boundary.
//
// Under the default [Disallow] policy New opens root as an [os.Root], which
// holds an open handle to the directory until [Sandbox.Close] is called.
func New(root string, opts ...Option) (*Sandbox, error) {
	const op = "new"

	cfg := defaultConfig()
	for _, opt := range opts {
		if err := opt(&cfg); err != nil {
			return nil, &Error{Op: op, Path: root, Err: err}
		}
	}

	if root == "" || strings.ContainsRune(root, 0) {
		return nil, &Error{Op: op, Path: root, Err: ErrInvalidPath}
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, &Error{Op: op, Path: root, Err: err}
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, &Error{Op: op, Path: root, Err: err}
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return nil, &Error{Op: op, Path: root, Err: err}
	}
	if !info.IsDir() {
		return nil, &Error{Op: op, Path: root, Err: errNotDir}
	}

	sb := &Sandbox{
		cfg: cfg,
		res: resolver.Resolver{
			RealRoot:       realRoot,
			AbsRoot:        absRoot,
			MaxLinkFollows: cfg.maxLinkFollows,
		},
	}
	switch cfg.policy {
	case Disallow:
		r, err := os.OpenRoot(realRoot)
		if err != nil {
			return nil, &Error{Op: op, Path: root, Err: err}
		}
		sb.backend = r
	case UncheckedSymlinks:
		sb.backend = backend.Dir(absRoot)
	}
	return sb, nil
}

// Close releases the resources held by the sandbox. After Close, file
// operations on any Path of the sandbox fail with an error wrapping
// [os.ErrClosed]. Close is idempotent.
func (sb *Sandbox) Close() error {
	if !sb.closed.CompareAndSwap(false, true) {
		return nil
	}
	return sb.backend.Close()
}

// Policy returns the sandbox's symbolic link policy.
func (sb *Sandbox) Policy() SymlinkPolicy { return sb.cfg.policy }

// MaxLinkFollows returns the maximum number of symbolic links followed while
// resolving a single path.
func (sb *Sandbox) MaxLinkFollows() int { return sb.cfg.maxLinkFollows }

// Root returns the Path of the sandbox root directory.
func (sb *Sandbox) Root() Path { return Path{sb: sb, rel: "."} }

// Join joins any number of path elements onto the sandbox root and returns
// the resulting Path. It is shorthand for sb.Root().Join(elem...); see
// [Path.Join] for the validation performed.
func (sb *Sandbox) Join(elem ...string) (Path, error) {
	return sb.Root().Join(elem...)
}

// Of returns the Path for name, which is typically untrusted input.
//
// A relative name is interpreted relative to the sandbox root. An absolute
// name is accepted only if it lies inside the sandbox, which eases migration
// of code that already builds absolute paths. In both cases the result is
// validated as described for [Path.Join].
func (sb *Sandbox) Of(name string) (Path, error) {
	const op = "of"

	if name == "" || strings.ContainsRune(name, 0) {
		return Path{}, &Error{Op: op, Path: name, Err: ErrInvalidPath}
	}
	if !filepath.IsAbs(name) {
		if lexical.IsRooted(name) {
			// Rooted but not absolute, such as `\dir` or `C:dir` on
			// Windows: its meaning depends on process state.
			return Path{}, &Error{Op: op, Path: name, Err: ErrInvalidPath}
		}
		return sb.newPath(op, name, name)
	}
	rel, ok := lexical.Within(filepath.Clean(name), sb.res.RealRoot, sb.res.AbsRoot)
	if !ok {
		return Path{}, &Error{Op: op, Path: name, Err: ErrEscapesSandbox}
	}
	return sb.newPath(op, name, rel)
}

// FS returns a file system rooted at the sandbox, for use with the [io/fs]
// ecosystem (for example [fs.WalkDir], [fs.Glob] or [net/http.FS]). Names
// passed to it are slash-separated and must satisfy [fs.ValidPath]; use
// [filepath.ToSlash] on [Path.Rel] to convert a Path.
//
// Under [Disallow] the result is backed by [os.Root.FS] and enforces the
// boundary on every access. Under [UncheckedSymlinks] it is [os.DirFS].
func (sb *Sandbox) FS() fs.FS { return sb.backend.FS() }

// newPath validates the sandbox-relative path rel and returns it as a Path.
// input is the caller-supplied text, used only for error reporting.
func (sb *Sandbox) newPath(op, input, rel string) (Path, error) {
	rel = filepath.Clean(rel)
	if lexical.Escapes(rel) {
		return Path{}, &Error{Op: op, Path: input, Err: ErrEscapesSandbox}
	}
	if !filepath.IsLocal(rel) {
		// Lexically inside the sandbox, but not a portable local name:
		// on Windows, a reserved device name or a name containing ':'.
		return Path{}, &Error{Op: op, Path: input, Err: ErrInvalidPath}
	}
	if sb.cfg.policy == Disallow {
		if _, err := sb.res.Resolve(rel); err != nil {
			return Path{}, &Error{Op: op, Path: input, Err: err}
		}
	}
	return Path{sb: sb, rel: rel}, nil
}
