// Package core implements the boxedpath Sandbox and Path types.
//
// The types are re-exported by package boxedpath through type aliases, so
// their methods form the public API. Package-level functions here, such as
// [Target] and [DangerouslyExposeUnderlyingPathString], are reachable only
// from within this module: they are the privileged interface used by the
// boxedpath/os package and must never be re-exported.
package core

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/owasp-untrust/boxed_path_go/internal/backend"
	"github.com/owasp-untrust/boxed_path_go/internal/resolver"
)

// errNotDir reports that a sandbox root is not a directory.
var errNotDir = errors.New("not a directory")

// Sandbox is a directory tree that confines every Path derived from it. It
// plays the role that package [path/filepath] plays for plain strings: a
// sandbox value takes the place of the filepath package qualifier, so
// filepath.Join(root, name) becomes sb.Join(root, name).
//
// A Sandbox is created with [New] and must be released with
// [Sandbox.Close], or used through [WithSandbox], which closes it. There is
// no default or global sandbox: every security boundary is established
// explicitly, and any number of sandboxes may coexist. A Sandbox is safe for
// concurrent use by multiple goroutines.
//
// A Sandbox never reveals its location on the host file system through its
// methods, its Paths' String methods, or the errors it returns.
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
// New fails if root is empty or malformed, does not exist, is not a
// directory, or cannot be opened, for example for lack of permission or of
// file descriptors. Under the default [Disallow] policy New opens root as an
// [os.Root], which holds an open directory handle until [Sandbox.Close] is
// called; on Windows that handle also prevents the root from being renamed
// or deleted.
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

// WithSandbox creates a Sandbox as [New] does, calls fn with it, and closes
// it when fn returns, so the caller cannot forget to release it. It returns
// the error from New or fn, joined with any error from Close.
//
// Paths obtained inside fn remain valid values afterwards, but every file
// operation on them fails with an error wrapping [os.ErrClosed].
func WithSandbox(root string, fn func(sb *Sandbox) error, opts ...Option) (err error) {
	sb, err := New(root, opts...)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := sb.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	return fn(sb)
}

// Close releases the resources held by the sandbox. After Close, file
// operations on any Path of the sandbox fail with an error wrapping
// [os.ErrClosed]; path manipulation keeps working. Close is idempotent.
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

// FS returns a file system rooted at the sandbox, for use with the [io/fs]
// ecosystem (for example [fs.Glob] or [net/http.FS]). Names passed to it are
// slash-separated and relative to the sandbox root, and must satisfy
// [fs.ValidPath].
//
// Under [Disallow] the result is backed by [os.Root.FS] and enforces the
// boundary on every access. Under [UncheckedSymlinks] it is [os.DirFS].
func (sb *Sandbox) FS() fs.FS { return sb.backend.FS() }
