// Package tests holds the black-box functional and security test suites
// for package boxedpath: path traversal, symbolic link and junction
// jailbreaks, time-of-check/time-of-use swaps, file operations, and fuzzing
// of the confinement invariant. It contains no code of its own.
//
// The suites use only the public API, exactly as a client would. Unit tests
// for internal packages live next to those packages.
package tests
