# boxedpath: Secure File Path Handling for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/owasp-untrust/boxed_path_go.svg)](https://pkg.go.dev/github.com/owasp-untrust/boxed_path_go)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

The Go implementation of the OWASP untrust **BoxedPath** library, a sibling of
the [C#](https://github.com/owasp-untrust/boxed_path_cs),
[C++](https://github.com/owasp-untrust/boxed_path_cpp),
[Java](https://github.com/owasp-untrust/boxed_path_java),
[JavaScript](https://github.com/owasp-untrust/boxed_path_js) and
[Python](https://github.com/owasp-untrust/boxed_path_py) versions. It confines
file system paths to a sandbox directory and defends against path traversal
and symbolic link jailbreak attacks on Linux, macOS, Windows and the BSDs.

## The Need

Applications that accept file names from users, uploads, archives or
configuration face:

- **Path traversal**: `../../etc/passwd` walking out of the intended directory.
- **Absolute path injection**: `/etc/passwd` or `C:\Windows\win.ini` replacing it.
- **Symlink jailbreak**: a lexically clean path escaping through a link planted
  inside the directory.
- **TOCTOU races**: a path that was checked being swapped for a link before use.

`filepath.Join` enforces none of this:

```go
filepath.Join("/srv/uploads", "../../etc/passwd") // "/etc/passwd"
```

## The Solution

- **`Sandbox`** designates a trusted root directory and the symbolic link policy.
- **`Path`** is an immutable value that is guaranteed to lie inside its sandbox.
  Every operation that derives a new `Path` validates it, and every file
  operation validates it again at the moment of use.

Under the default `Disallow` policy, validation happens in two layers:

1. The package resolves every symbolic link component by component, as the
   kernel would, and fails as soon as one leads outside the root or more than
   `MaxLinkFollows` links have been followed.
2. The file operation itself runs through Go's [`os.Root`](https://pkg.go.dev/os#Root),
   so the kernel enforces the boundary again during the system call. A link
   swapped in after validation still cannot lead outside.

## Key Features

- Blocks `..` traversal, absolute and rooted elements, and NUL bytes.
- On Windows, also blocks drive-relative paths (`C:x`), UNC paths, alternate
  data streams (`file:stream`) and reserved device names (`NUL`, `COM1`, ...).
  Directory junctions are resolved like symbolic links.
- Resolves symlinks with a configurable limit, which stops link bombs and cycles.
- Race-resistant file I/O through `os.Root`.
- Integrates with `io/fs` (`fs.WalkDir`, `fs.Glob`, `http.FS`, ...).
- Does not reveal the host's directory layout: `Path.String()` prints
  `[SANDBOX_ROOT]/a/b.txt`, and errors name files only by their
  sandbox-relative path.
- Uses only the standard library and has no dependencies.

## Installation

```sh
go get github.com/owasp-untrust/boxed_path_go
```

Requires Go 1.26 or later.

## Usage

```go
import boxedpath "github.com/owasp-untrust/boxed_path_go"

sb, err := boxedpath.New("/srv/uploads")
if err != nil {
	return err
}
defer sb.Close()

// Untrusted input goes through Join (relative) or Of (relative or absolute).
p, err := sb.Join("users", userName, fileName)
if errors.Is(err, boxedpath.ErrEscapesSandbox) {
	return fmt.Errorf("rejected %q: %w", fileName, err)
}
if err != nil {
	return err
}

if err := p.Parent().MkdirAll(0o750); err != nil {
	return err
}
if err := p.WriteFile(data, 0o640); err != nil {
	return err
}
log.Printf("stored %v", p) // stored [SANDBOX_ROOT]/users/alice/photo.jpg
```

### File operations

`Path` mirrors the `os` package:

| `os` / `filepath`          | `boxedpath.Path`         |
|----------------------------|--------------------------|
| `os.Open(name)`            | `p.Open()`               |
| `os.Create(name)`          | `p.Create()`             |
| `os.OpenFile(name, f, m)`  | `p.OpenFile(f, m)`       |
| `os.ReadFile(name)`        | `p.ReadFile()`           |
| `os.WriteFile(name, d, m)` | `p.WriteFile(d, m)`      |
| `os.Stat` / `os.Lstat`     | `p.Stat()` / `p.Lstat()` |
| `os.Mkdir` / `os.MkdirAll` | `p.Mkdir(m)` / `p.MkdirAll(m)` |
| `os.ReadDir(name)`         | `p.ReadDir()`            |
| `os.Remove` / `os.RemoveAll` | `p.Remove()` / `p.RemoveAll()` |
| `os.Rename(a, b)`          | `a.Rename(b)`            |
| `os.Chmod(name, m)`        | `p.Chmod(m)`             |
| `filepath.Join(base, e...)`| `p.Join(e...)`           |
| `filepath.Dir` / `Base` / `Ext` | `p.Parent()` / `p.Base()` / `p.Ext()` |
| `os.DirFS(root)`           | `sb.FS()`                |

`Remove`, `RemoveAll` and `Rename` act on a symbolic link itself, never on its
target, and refuse to act on the sandbox root (`ErrSandboxRoot`).

### Errors

Sandbox failures are `*boxedpath.Error` values that wrap a sentinel:

| Sentinel            | Meaning                                                   |
|---------------------|-----------------------------------------------------------|
| `ErrEscapesSandbox` | The path resolves, lexically or through a link, outside the sandbox. |
| `ErrSymlinkLimit`   | More than `MaxLinkFollows` links were followed.            |
| `ErrInvalidPath`    | NUL byte, absolute element, reserved Windows name, and so on. |
| `ErrSandboxRoot`    | Remove or rename of the sandbox root.                      |

Errors from the operating system (for example `fs.ErrNotExist`) are passed
through unchanged and can be tested with `errors.Is` as usual.

### Escape hatches

Some APIs accept only a string path. Two explicitly named methods exist for
them:

- `p.ValidateAndExpose()` re-validates and returns the physical host path. Use
  it immediately and never store it: it is outside the package's protection.
- `p.UnsafeString()` returns the host path without validation, for diagnostics
  only.

## Migration from `os` and `path/filepath`

**Before:**

```go
base := "/srv/uploads"
name := filepath.Join(base, r.URL.Query().Get("file")) // traversal!
data, err := os.ReadFile(name)
```

**After:**

```go
sb, err := boxedpath.New("/srv/uploads") // once, at start-up
// ...
p, err := sb.Join(r.URL.Query().Get("file"))
if err != nil {
	http.Error(w, "invalid file name", http.StatusBadRequest)
	return
}
data, err := p.ReadFile()
```

Code that already builds absolute paths can use `sb.Of(absPath)`, which
accepts them only when they lie inside the sandbox.

## Advanced Configuration

```go
// Default: resolve links and block any that leave the sandbox.
sb, err := boxedpath.New(root)

// Raise or lower the link-follow limit (default 40, as on Linux).
sb, err := boxedpath.New(root, boxedpath.WithMaxLinkFollows(5))

// Lexical checks only: links may point anywhere. Use only when no untrusted
// party can create links inside the sandbox.
sb, err := boxedpath.New(root, boxedpath.WithSymlinkPolicy(boxedpath.UncheckedSymlinks))
```

## Cross-Language API Map

| Concept                 | Go                        | C#                           | Java                    | Python                            |
|-------------------------|---------------------------|------------------------------|-------------------------|-----------------------------------|
| Create sandbox          | `boxedpath.New(root)`     | `PathSandbox.BoxRoot(root)`  | `PathSandbox.boxroot(root)` | `PathSandbox(root)`           |
| Path from input         | `sb.Join(..)` / `sb.Of(..)` | `sandbox.Of(..)`           | `sandbox.of(..)`        | `sandbox / ..`                    |
| Join                    | `p.Join(..)`              | `p.Combine(..)`              | `p.resolve(..)`         | `p / ..`                          |
| Symlink policy          | `Disallow` / `UncheckedSymlinks` | `DISALLOW` / `UNCHECKED_SYMLINKS` | same as C#   | n/a                               |
| Link-follow limit       | `WithMaxLinkFollows(n)`   | `maxLinkFollows`             | n/a                     | n/a                               |
| Exposed host path       | `p.ValidateAndExpose()`   | `p.ValidateAndExpose()`      | n/a                     | `p.insecure_unrestrained_realpath()` |

## Security Model and Limitations

- The sandbox root is trusted. Links in the root path itself are resolved
  once, when the sandbox is created.
- `..` in caller input is handled lexically (`a/link/../b` means `a/b`), as
  in `filepath.Join`. `..` inside a link's target is handled physically,
  as the kernel would.
- Like `os.Root`, the package does not stop crossing mount points, bind
  mounts, or access to device files or `/proc` entries inside the sandbox.
- Hard links cannot be detected, because a hard link is indistinguishable
  from the file itself. Do not let untrusted parties create hard links inside
  the sandbox.
- A `Path` whose links lead outside the sandbox cannot be created, so such a
  link can be removed only by removing a directory that contains it
  (`RemoveAll` never follows links).

## Example

[`examples/safeserve`](examples/safeserve) is a small HTTP file store that takes
file names from untrusted clients:

```sh
go run ./examples/safeserve -root ./data
curl -T notes.txt localhost:8080/files/notes.txt               # 201 Created
curl --path-as-is localhost:8080/files/../../etc/passwd         # 400 Bad Request
```

## Project Layout

```text
.
├── doc.go, errors.go, options.go   Package documentation, errors, options
├── sandbox.go                      Sandbox: creation, Join, Of, FS, Close
├── path.go                         Path: lexical operations and escape hatches
├── file.go                         Path: file operations
├── example_test.go                 Examples shown on pkg.go.dev
├── internal/
│   ├── lexical/                    Pure string predicates (rooted, escapes, within)
│   ├── resolver/                   Component-by-component symlink resolution
│   ├── backend/                    File operation backends (os.Root and plain os)
│   └── testutil/                   Shared test fixtures and assertions
├── tests/                          Black-box security and functional suites, fuzzing
├── examples/safeserve/             Runnable HTTP file store demo
└── .github/workflows/ci.yml        Linux, macOS and Windows CI
```

Only the root package is public. Everything under `internal/` can be changed
without breaking users.

## Development

```sh
go vet ./...
go test -race ./...
go test -run='^$' -fuzz=FuzzJoin -fuzztime=60s ./tests
```

The symbolic link tests skip when the current user cannot create links, for
example on Windows without Developer Mode or elevation. The Windows junction
tests need no privilege and always run.

## License

Licensed under the [Apache License 2.0](LICENSE).
