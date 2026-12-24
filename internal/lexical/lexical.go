// Package lexical provides the purely lexical path predicates shared by the
// boxedpath packages. Nothing in it touches the file system.
package lexical

import (
	"os"
	"path/filepath"
	"strings"
)

// IsSeparator reports whether r is a path separator on the current
// operating system. On Windows both '\' and '/' are separators.
func IsSeparator(r rune) bool {
	return r < 0x80 && os.IsPathSeparator(uint8(r))
}

// Split splits p at every path separator, dropping empty elements.
func Split(p string) []string {
	return strings.FieldsFunc(p, IsSeparator)
}

// Join joins elems into a relative path, returning "." for no elements.
func Join(elems []string) string {
	if len(elems) == 0 {
		return "."
	}
	return filepath.Join(elems...)
}

// IsRooted reports whether p is absolute, carries a volume name, or begins
// with a path separator. On Windows this covers forms such as `\dir` and
// `C:dir` that [filepath.IsAbs] does not consider absolute.
func IsRooted(p string) bool {
	return filepath.IsAbs(p) ||
		filepath.VolumeName(p) != "" ||
		(p != "" && os.IsPathSeparator(p[0]))
}

// Escapes reports whether the cleaned path p leaves its starting directory:
// it is "..", begins with a ".." element, or is rooted.
func Escapes(p string) bool {
	return p == ".." ||
		strings.HasPrefix(p, ".."+string(filepath.Separator)) ||
		IsRooted(p)
}

// Within reports whether the absolute, cleaned path abs lies inside one of
// the directories in bases and, if so, returns it relative to the first
// such base. Comparison follows [filepath.Rel], which is case-insensitive
// on Windows.
func Within(abs string, bases ...string) (string, bool) {
	for _, base := range bases {
		rel, err := filepath.Rel(base, abs)
		if err == nil && !Escapes(rel) {
			return rel, true
		}
	}
	return "", false
}
