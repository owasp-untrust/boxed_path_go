package boxedpath

import (
	"errors"
	"strconv"
)

// SymlinkPolicy controls how a [Sandbox] treats symbolic links.
type SymlinkPolicy int

const (
	// Disallow resolves every symbolic link component by component and
	// rejects any path whose physical location falls outside the sandbox.
	// File operations are additionally performed through an [os.Root], so
	// the kernel re-enforces the boundary at the moment of access. This is
	// the default and is the only policy that defends against symlink
	// jailbreaks and time-of-check/time-of-use races.
	Disallow SymlinkPolicy = iota

	// UncheckedSymlinks enforces the sandbox boundary lexically only.
	// Symbolic links are not inspected and may point anywhere. Use it only
	// when no untrusted party can create links inside the sandbox.
	UncheckedSymlinks
)

// String returns the name of the policy.
func (p SymlinkPolicy) String() string {
	switch p {
	case Disallow:
		return "Disallow"
	case UncheckedSymlinks:
		return "UncheckedSymlinks"
	default:
		return "SymlinkPolicy(" + strconv.Itoa(int(p)) + ")"
	}
}

// DefaultMaxLinkFollows is the default limit on the number of symbolic links
// followed while resolving a single path. It matches the MAXSYMLINKS limit
// of Linux.
const DefaultMaxLinkFollows = 40

// config holds the settings assembled from [Option] values.
type config struct {
	policy         SymlinkPolicy
	maxLinkFollows int
}

func defaultConfig() config {
	return config{
		policy:         Disallow,
		maxLinkFollows: DefaultMaxLinkFollows,
	}
}

// Option configures a [Sandbox] created by [New].
type Option func(*config) error

// WithSymlinkPolicy sets the symbolic link policy. The default is
// [Disallow].
func WithSymlinkPolicy(p SymlinkPolicy) Option {
	return func(c *config) error {
		if p != Disallow && p != UncheckedSymlinks {
			return errors.New("unknown " + p.String())
		}
		c.policy = p
		return nil
	}
}

// WithMaxLinkFollows sets the maximum number of symbolic links followed
// while resolving a single path. Exceeding it fails with [ErrSymlinkLimit],
// which bounds the work an attacker can cause with link chains or cycles.
// n must not be negative; zero forbids following any link. The default is
// [DefaultMaxLinkFollows].
func WithMaxLinkFollows(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return errors.New("negative max link follows " + strconv.Itoa(n))
		}
		c.maxLinkFollows = n
		return nil
	}
}
