package core

import (
	"os"
	"path/filepath"

	"github.com/owasp-untrust/boxed_path_go/internal/backend"
)

// Privileged access.
//
// The functions below hand out what a Path deliberately hides: the
// sandbox's file system handle and the physical location of the Path. They
// are plain functions rather than methods so that they are not reachable
// through the public type aliases; because this package is internal, only
// code inside this module can call them. They exist for the boxedpath/os
// package. Code elsewhere in the module that calls them should be confined
// to that package by a build gate.

// Target validates p for the file operation op against the current state of
// the file system and returns the backend through which to perform the
// operation together with the name to pass to it.
//
// The name is relative to the backend's root, with every symbolic link
// resolved under [Disallow]; the backend is then an [os.Root], so the kernel
// enforces the boundary once more at the moment of access. If follow is
// false, a symbolic link in the final element is left unresolved, so that
// the operation acts on the link itself.
//
// Target fails with p's own error if p is invalid, and with an error
// wrapping [os.ErrClosed] if the sandbox has been closed.
func Target(op string, p Path, follow bool) (backend.Backend, string, error) {
	if err := p.Err(); err != nil {
		return nil, "", err
	}
	sb := p.sb
	if sb.closed.Load() {
		return nil, "", &Error{Op: op, Path: p.rel, Err: os.ErrClosed}
	}
	if sb.cfg.policy != Disallow {
		return sb.backend, p.rel, nil
	}

	resolve := sb.res.ResolveParent
	if follow {
		resolve = sb.res.Resolve
	}
	name, err := resolve(p.rel)
	if err != nil {
		return nil, "", &Error{Op: op, Path: p.rel, Err: err}
	}
	return sb.backend, name, nil
}

// MutableTarget is [Target] for operations that remove or replace the final
// element of p. They never follow a symbolic link in that element and are
// refused on the sandbox root with an error wrapping [ErrSandboxRoot].
func MutableTarget(op string, p Path) (backend.Backend, string, error) {
	if p.IsRoot() {
		return nil, "", &Error{Op: op, Path: p.rel, Err: ErrSandboxRoot}
	}
	return Target(op, p, false)
}

// SameSandbox reports whether two valid Paths belong to the same sandbox.
// Operations on more than one Path, such as rename, must refuse to mix
// sandboxes.
func SameSandbox(a, b Path) bool { return a.sb != nil && a.sb == b.sb }

// DangerouslyExposeUnderlyingPathString validates p against the current
// state of the file system and returns the physical host path it
// designates, with symbolic links resolved under [Disallow].
//
// The result is outside the protection of the sandbox: the file system can
// change between this call and any use of the string. It exists for the
// rare file operation that no [os.Root] method covers. Prefer [Target],
// which keeps access confined to the sandbox's handle.
func DangerouslyExposeUnderlyingPathString(p Path) (string, error) {
	const op = "expose"

	_, name, err := Target(op, p, true)
	if err != nil {
		return "", err
	}
	if p.sb.cfg.policy != Disallow {
		return filepath.Join(p.sb.res.AbsRoot, name), nil
	}
	return filepath.Join(p.sb.res.RealRoot, name), nil
}
