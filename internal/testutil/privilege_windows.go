//go:build windows

package testutil

import (
	"errors"
	"os/exec"
	"syscall"
	"testing"
)

// errorPrivilegeNotHeld is ERROR_PRIVILEGE_NOT_HELD, returned when creating
// a symbolic link without SeCreateSymbolicLinkPrivilege or Developer Mode.
const errorPrivilegeNotHeld syscall.Errno = 1314

// isPrivilegeError reports whether err means that the current user lacks the
// privilege to create a symbolic link.
func isPrivilegeError(err error) bool {
	return errors.Is(err, errorPrivilegeNotHeld)
}

// Junction creates a Windows directory junction. Unlike symbolic links,
// junctions need no special privilege.
func Junction(t testing.TB, target, link string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J %q %q: %v: %s", link, target, err, out)
	}
}
