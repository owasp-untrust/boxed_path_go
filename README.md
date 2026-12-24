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

Go's [`os.Root`](https://pkg.go.dev/os#Root) confines individual file
operations, but paths remain plain strings: nothing in the type system tells a
confined path from an unconfined one, so nothing stops a string built with
`filepath.Join` from reaching `os.ReadFile`.

## The Solution

BoxedPath is a **typed** abstraction over Go's file system API. It is made of
two packages that replace the two standard ones:

| Standard library | BoxedPath                                   | Role                                  |
|------------------|---------------------------------------------|---------------------------------------|
| `path/filepath`  | a `*boxedpath.Sandbox` value                | Build and manipulate paths            |
| `os`             | `github.com/owasp-untrust/boxed_path_go/os` | Perform file operations on those paths |

- **`Sandbox`** designates a trusted root directory. Its methods take the
  place of the `filepath` package qualifier: `filepath.Join(root, name)`
  becomes `sb.Join(root, name)`, `filepath.Dir(p)` becomes `sb.Dir(p)`.
- **`Path`** is an immutable path bound to exactly one sandbox. Paths can only
  be obtained from a sandbox, never converted from a string.
- **`boxed_path_go/os`** declares `package os` and offers `ReadFile`,
  `WriteFile`, `MkdirAll` and the rest with their standard names and
  signatures, except that they accept only a `Path`. Switching the import makes
  any remaining unconfined string path a **compile-time error**.

Enforcement is layered:

1. **At construction**, lexically: path manipulation never fails, exactly like
   `filepath`, but a `..` that climbs out, an absolute element, or a NUL byte is
   detected immediately and recorded in the `Path`. An invalid `Path` stays
   invalid through every further manipulation.
2. **At use**, physically: every file operation first reports a recorded error,
   then resolves every symbolic link component by component, as the kernel
   would, and fails as soon as one leads outside the root.
3. **During the system call**: the operation runs through the sandbox's
   `os.Root`, so the kernel enforces the boundary again. A link swapped in
   after validation still cannot lead outside.

## Key Features

- Drop-in replacement for the standard `os` file functions: mostly an import change.
- `Sandbox` methods accept both `Path` and `string` (generic methods, Go 1.27).
- Lazy error reporting: no extra error handling compared to `filepath`.
- Blocks `..` traversal, absolute and rooted elements, and NUL bytes.
- On Windows, also blocks drive-relative paths (`C:x`), UNC paths, alternate
  data streams (`file:stream`) and reserved device names (`NUL`, `COM1`, ...).
  Directory junctions are resolved like symbolic links.
- Resolves symlinks with a configurable limit, which stops link bombs and cycles.
- Race-resistant file I/O through `os.Root`.
- Multiple independent sandboxes; Paths of one cannot be used with another.
- Integrates with `io/fs` (`fs.Glob`, `http.FS`, ...) and offers `sb.WalkDir`.
- Does not reveal the host's directory layout: `Path.String()` prints
  `[SANDBOX_ROOT]/a/b.txt`, and errors name files only by their
  sandbox-relative path. No public API returns a host path.
- Uses only the standard library and has no dependencies.

## Installation

```sh
go get github.com/owasp-untrust/boxed_path_go
```

Requires Go 1.27 or later (for generic methods).

## Usage

```go
import (
	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/os"
)

sb, err := boxedpath.New("/srv/uploads")
if err != nil {
	return err
}
defer sb.Close()

// Untrusted input. Building the Path never fails...
p := sb.Join(sb.Root(), "users", userName, fileName)

// ...problems are reported by the file operations, like any I/O error.
if err := os.MkdirAll(sb.Dir(p), 0o750); err != nil {
	return err // wraps boxedpath.ErrEscapesSandbox for "../../etc/passwd"
}
if err := os.WriteFile(p, data, 0o640); err != nil {
	return err
}
log.Printf("stored %v", p) // stored [SANDBOX_ROOT]/users/alice/photo.jpg
```

To reject bad input early, for example with `400 Bad Request` before reading a
request body, check `p.Err()`.

### Strings and Paths

Every `Sandbox` path method accepts a `Path` of that sandbox or a `string`:

```go
img := sb.Join("images", "photo.jpg")   // string base, relative to the root
img  = sb.Join(sb.Root(), "images/photo.jpg")
img  = sb.Join("/srv/uploads/images", "photo.jpg") // absolute: must be inside
dir := sb.Dir(img)                      // Path
dir  = sb.Dir("images/photo.jpg")       // Path
```

Strings are always interpreted relative to the sandbox root, never relative to
the working directory. Only the first argument of `Join` may be a `Path`; the
remaining elements are strings.

### Path manipulation: `path/filepath` → `Sandbox`

| `path/filepath`                | `Sandbox`                    | Result            |
|--------------------------------|------------------------------|-------------------|
| `filepath.Join(base, elem...)` | `sb.Join(base, elem...)`     | `Path`            |
| `filepath.Clean(p)`            | `sb.Clean(p)`                | `Path`            |
| `filepath.Dir(p)`              | `sb.Dir(p)`                  | `Path`            |
| `filepath.Split(p)`            | `sb.Split(p)`                | `Path`, `string`  |
| `filepath.Base(p)`             | `sb.Base(p)`                 | `string`          |
| `filepath.Ext(p)`              | `sb.Ext(p)`                  | `string`          |
| `filepath.Rel(base, target)`   | `sb.Rel(base, target)`       | `string`, `error` |
| `filepath.WalkDir(root, fn)`   | `sb.WalkDir(root, fn)`       | `error`           |
| `os.DirFS(root)`               | `sb.FS()`                    | `fs.FS`           |

Operations that designate a location return a `Path`; those that return a name
component or a relative expression (`Base`, `Ext`, `Rel`) return a `string`.
The directory of the root is the root itself, so `Dir` can never leave the
sandbox.

### File operations: `os` → `boxed_path_go/os`

Same names, same signatures, `Path` instead of `string`:

`Open`, `Create`, `OpenFile`, `ReadFile`, `WriteFile`, `Stat`, `Lstat`,
`Mkdir`, `MkdirAll`, `ReadDir`, `Chmod`, `Chtimes`, `Remove`, `RemoveAll`,
`Rename`.

The package also re-exports what file-handling code commonly needs from the
standard package, as the same values: `File`, `FileInfo`, `FileMode`,
`DirEntry`, `PathError`, `LinkError`, the `O_*` flags, the `Mode*` bits,
`ErrNotExist` and the other error values, `IsExist`, `IsNotExist`,
`IsPermission`, `Stdin`, `Stdout`, `Stderr`, `Getenv`, `LookupEnv` and `Exit`.
For anything else, import the standard package under another name
(`import stdos "os"`).

`Lstat`, `Remove`, `RemoveAll` and `Rename` act on a symbolic link itself,
never on its target, and `Remove`, `RemoveAll` and `Rename` refuse to act on
the sandbox root (`ErrSandboxRoot`). `Rename` refuses to move a file between
sandboxes (`ErrCrossSandbox`).

### Lifecycle

A sandbox must be created explicitly; there is no default or global one. Under
the default policy it holds an open directory handle (file descriptor on Unix,
handle on Windows, where it also prevents the root from being renamed or
deleted), so it must be closed:

```go
// Application-wide: create at start-up, share across goroutines, close at shutdown.
sb, err := boxedpath.New(root)
if err != nil {
	return err
}
defer sb.Close()

// Scoped: WithSandbox closes the sandbox when the function returns.
err := boxedpath.WithSandbox(root, func(sb *boxedpath.Sandbox) error {
	return os.WriteFile(sb.Join("", "report.txt"), data, 0o640)
})
```

`New` can fail: the root may not exist, may not be a directory, or may not be
openable (permissions, descriptor exhaustion). After `Close`, path manipulation
still works, but every file operation fails with `os.ErrClosed`.

Any number of sandboxes may coexist, each a separate security boundary:

```go
uploads, err := boxedpath.New("/data/uploads")
reports, err := boxedpath.New("/data/reports")
```

### Errors

Sandbox failures are `*boxedpath.Error` values that wrap a sentinel:

| Sentinel            | Meaning                                                   |
|---------------------|-----------------------------------------------------------|
| `ErrEscapesSandbox` | The path resolves, lexically or through a link, outside the sandbox. |
| `ErrSymlinkLimit`   | More than `MaxLinkFollows` links were followed.            |
| `ErrInvalidPath`    | NUL byte, absolute element, reserved Windows name, zero `Path`, and so on. |
| `ErrCrossSandbox`   | A `Path` used with a sandbox it does not belong to.         |
| `ErrSandboxRoot`    | Remove or rename of the sandbox root.                      |

Errors from the operating system (for example `os.ErrNotExist`) are passed
through unchanged and can be tested with `errors.Is` as usual.

### No escape hatch for application code

No public method returns the host path behind a `Path`. The privileged
operations (handing out the sandbox's `os.Root` together with the resolved
name, and `DangerouslyExposeUnderlyingPathString`) live in the module's
`internal/core` package. They are plain functions rather than methods, so the
public type aliases do not carry them, and Go's `internal` rule makes importing
them a build error for every package outside this module. To hand a file to an
API that needs a string, open it with `os.Open` and pass the `*os.File`.

## Migration from `os` and `path/filepath`

**Before:**

```go
import (
	"os"
	"path/filepath"
)

name := filepath.Join(root, r.PathValue("name")) // traversal!
data, err := os.ReadFile(name)
```

**After:**

```go
import (
	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/os"
)

sb, err := boxedpath.New(root) // once, at start-up; defer sb.Close()
// ...
name := sb.Join(root, r.PathValue("name")) // root may stay the absolute string
data, err := os.ReadFile(name)
```

| Step                     | Standard Go                  | BoxedPath                         |
|--------------------------|------------------------------|-----------------------------------|
| Imports                  | `"path/filepath"`, `"os"`    | `boxedpath "…/boxed_path_go"`, `"…/boxed_path_go/os"` |
| Initialization           | none                         | `sb, err := boxedpath.New(root)`  |
| Cleanup                  | none                         | `defer sb.Close()`                |
| Join                     | `filepath.Join(root, name)`  | `sb.Join(root, name)`             |
| Parent                   | `filepath.Dir(p)`            | `sb.Dir(p)`                       |
| Read, write, create dirs | `os.ReadFile(p)` …           | `os.ReadFile(p)` … (unchanged)    |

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

## Build Gates

The type system already rules out passing a string to the replacement `os`
package. A build gate (a static analyzer in CI) can close the remaining gaps:

- forbid importing the standard `os` and `path/filepath` file functions outside
  designated infrastructure code;
- require the error from `boxedpath.New` to be checked and `defer sb.Close()`
  to follow it, or `WithSandbox` to be used;
- confine use of `internal/core`'s privileged functions to the `os` package of
  this module.

## Cross-Language API Map

| Concept                 | Go                        | C#                           | Java                    | Python                            |
|-------------------------|---------------------------|------------------------------|-------------------------|-----------------------------------|
| Create sandbox          | `boxedpath.New(root)`     | `PathSandbox.BoxRoot(root)`  | `PathSandbox.boxroot(root)` | `PathSandbox(root)`           |
| Path from input         | `sb.Join(base, ..)`       | `sandbox.Of(..)`             | `sandbox.of(..)`        | `sandbox / ..`                    |
| Parent                  | `sb.Dir(p)`               | `p.Parent`                   | `p.getParent()`         | `p.parent`                        |
| File operations         | `os.ReadFile(p)` (`boxed_path_go/os`) | `BoxedFile.ReadAllText(p)` | `Files.readString(p)` (NIO provider) | `p.open()`       |
| Symlink policy          | `Disallow` / `UncheckedSymlinks` | `DISALLOW` / `UNCHECKED_SYMLINKS` | same as C#   | n/a                               |
| Link-follow limit       | `WithMaxLinkFollows(n)`   | `maxLinkFollows`             | n/a                     | n/a                               |
| Exposed host path       | internal only             | `p.ValidateAndExpose()`      | n/a                     | `p.insecure_unrestrained_realpath()` |

## Security Model and Limitations

- The sandbox root is trusted. Links in the root path itself are resolved
  once, when the sandbox is created.
- A `Path` is a sandbox-bound path *expression*, not a validated location:
  symbolic links are checked when it is used, because the file system can
  change between construction and use.
- `..` in caller input is handled lexically (`a/link/../b` means `a/b`), as
  in `filepath.Join`. `..` inside a link's target is handled physically,
  as the kernel would.
- Like `os.Root`, the package does not stop crossing mount points, bind
  mounts, or access to device files or `/proc` entries inside the sandbox.
- Hard links cannot be detected, because a hard link is indistinguishable
  from the file itself. Do not let untrusted parties create hard links inside
  the sandbox.
- A `*os.File` returned by `os.Open` is an ordinary standard-library file;
  what is done with it afterwards is outside the sandbox's control.

## Example

[`examples/safeserve`](examples/safeserve) is a small HTTP file store that takes
file names from untrusted clients:

```sh
go run ./examples/safeserve -root ./data
curl -T notes.txt localhost:8080/files/notes.txt               # 201 Created
curl localhost:8080/files/..%2f..%2fetc%2fpasswd               # 403 Forbidden
```

## Project Layout

```text
.
├── doc.go                          Package documentation
├── boxedpath.go                    Public API: type aliases, New, WithSandbox, options, errors
├── example_test.go                 Examples shown on pkg.go.dev
├── os/                             package os: sandboxed replacement for the standard os
├── internal/
│   ├── core/                       Sandbox and Path, filepath-style methods, privileged access
│   ├── lexical/                    Pure string predicates (rooted, escapes, within)
│   ├── resolver/                   Component-by-component symlink resolution
│   ├── backend/                    File operation backends (os.Root and plain os)
│   └── testutil/                   Shared test fixtures and assertions
├── tests/                          Black-box security and functional suites, fuzzing
├── examples/safeserve/             Runnable HTTP file store demo
└── .github/workflows/ci.yml        Linux, macOS and Windows CI
```

Only the root package and `os` are public. Everything under `internal/` can be
changed without breaking users, and cannot be imported by them.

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
