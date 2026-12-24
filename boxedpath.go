package boxedpath

import "github.com/owasp-untrust/boxed_path_go/internal/core"

// Sandbox is a directory tree that confines every [Path] derived from it.
// Its methods take the place of package [path/filepath]: sb.Join, sb.Dir,
// sb.Base, sb.Ext, sb.Clean, sb.Split, sb.Rel and sb.WalkDir. See
// [core.Sandbox] for the full method set.
//
// A Sandbox is created with [New] and released with Sandbox.Close, or
// scoped with [WithSandbox]. It is safe for concurrent use.
type Sandbox = core.Sandbox

// Path is an immutable path expression bound to exactly one [Sandbox].
// Problems found while building it are recorded and reported by Path.Err
// and by every file operation of package [github.com/owasp-untrust/boxed_path_go/os]
// that receives it. See [core.Path] for its methods.
type Path = core.Path

// PathInput is the set of types accepted by the path manipulation methods
// of a [Sandbox]: a [Path] of that sandbox, or a string interpreted
// relative to the sandbox root.
type PathInput = core.PathInput

// Error records a failed sandbox operation. Its Path field never contains
// the sandbox's location on the host, so it is safe to log.
type Error = core.Error

// Sentinel errors reported by this module. They are always wrapped in an
// [*Error], so test for them with [errors.Is].
var (
	// ErrEscapesSandbox reports that a path resolves, lexically or through a
	// symbolic link, to a location outside its sandbox.
	ErrEscapesSandbox = core.ErrEscapesSandbox

	// ErrSymlinkLimit reports that resolving a path required following more
	// symbolic links than the sandbox permits (see [WithMaxLinkFollows]).
	ErrSymlinkLimit = core.ErrSymlinkLimit

	// ErrInvalidPath reports a malformed path, such as one that contains a
	// NUL byte, an absolute element passed to Join, or the zero Path.
	ErrInvalidPath = core.ErrInvalidPath

	// ErrCrossSandbox reports that a Path was used with a sandbox other than
	// the one it belongs to, for example renaming across sandboxes.
	ErrCrossSandbox = core.ErrCrossSandbox

	// ErrSandboxRoot reports an attempt to remove or rename the sandbox root
	// itself.
	ErrSandboxRoot = core.ErrSandboxRoot
)

// New returns a [Sandbox] rooted at the directory root, which must already
// exist. The caller must call Sandbox.Close when done with it:
//
//	sb, err := boxedpath.New(root)
//	if err != nil {
//		return err
//	}
//	defer sb.Close()
//
// The root is trusted and resolved once, here. New fails if root is empty
// or malformed, does not exist, is not a directory, or cannot be opened.
// Under the default [Disallow] policy the sandbox holds an open directory
// handle (an [os.Root]) until it is closed.
func New(root string, opts ...Option) (*Sandbox, error) {
	return core.New(root, opts...)
}

// WithSandbox creates a [Sandbox] as [New] does, calls fn with it, and
// closes it when fn returns. It returns the error from New or fn, joined
// with any error from closing.
func WithSandbox(root string, fn func(sb *Sandbox) error, opts ...Option) error {
	return core.WithSandbox(root, fn, opts...)
}

// SymlinkPolicy controls how a [Sandbox] treats symbolic links.
type SymlinkPolicy = core.SymlinkPolicy

const (
	// Disallow resolves every symbolic link component by component and
	// rejects any path whose physical location falls outside the sandbox.
	// File operations are additionally performed through an [os.Root], so
	// the kernel re-enforces the boundary at the moment of access. This is
	// the default and the only policy that defends against symlink
	// jailbreaks and time-of-check/time-of-use races.
	Disallow = core.Disallow

	// UncheckedSymlinks enforces the sandbox boundary lexically only.
	// Symbolic links are not inspected and may point anywhere. Use it only
	// when no untrusted party can create links inside the sandbox.
	UncheckedSymlinks = core.UncheckedSymlinks
)

// DefaultMaxLinkFollows is the default limit on the number of symbolic links
// followed while resolving a single path. It matches the MAXSYMLINKS limit
// of Linux.
const DefaultMaxLinkFollows = core.DefaultMaxLinkFollows

// Option configures a [Sandbox] created by [New] or [WithSandbox].
type Option = core.Option

// WithSymlinkPolicy sets the symbolic link policy. The default is
// [Disallow].
func WithSymlinkPolicy(p SymlinkPolicy) Option { return core.WithSymlinkPolicy(p) }

// WithMaxLinkFollows sets the maximum number of symbolic links followed
// while resolving a single path. Exceeding it fails with [ErrSymlinkLimit],
// which bounds the work an attacker can cause with link chains or cycles.
// n must not be negative; zero forbids following any link. The default is
// [DefaultMaxLinkFollows].
func WithMaxLinkFollows(n int) Option { return core.WithMaxLinkFollows(n) }
