//go:build !windows

package testutil

// isPrivilegeError reports whether err means that the current user lacks the
// privilege to create a symbolic link. Unix systems impose no such
// privilege.
func isPrivilegeError(error) bool { return false }
