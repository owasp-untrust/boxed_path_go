package boxedpath_test

import (
	"errors"
	"fmt"
	"log"
	stdos "os"
	"path/filepath"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/os"
)

// tempDir returns a new temporary directory and a function removing it.
func tempDir() (string, func()) {
	dir, err := stdos.MkdirTemp("", "boxedpath")
	if err != nil {
		log.Fatal(err)
	}
	return dir, func() { stdos.RemoveAll(dir) }
}

func Example() {
	dir, cleanup := tempDir()
	defer cleanup()

	sb, err := boxedpath.New(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Close()

	// A well-behaved name from an untrusted client.
	p := sb.Join(sb.Root(), "reports", "q3.txt")
	if err := os.MkdirAll(sb.Dir(p), 0o750); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("quarterly numbers"), 0o640); err != nil {
		log.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(p, "=", string(data))

	// A hostile one. Building the Path does not fail; using it does.
	evil := sb.Join(sb.Root(), "../../etc/passwd")
	_, err = os.ReadFile(evil)
	fmt.Println(errors.Is(err, boxedpath.ErrEscapesSandbox))

	// Output:
	// [SANDBOX_ROOT]/reports/q3.txt = quarterly numbers
	// true
}

func ExampleWithSandbox() {
	dir, cleanup := tempDir()
	defer cleanup()

	// The sandbox is closed when the function returns.
	err := boxedpath.WithSandbox(dir, func(sb *boxedpath.Sandbox) error {
		return os.WriteFile(sb.Join("", "hello.txt"), []byte("hi"), 0o640)
	})
	fmt.Println(err)

	// Output:
	// <nil>
}

func ExamplePath_Err() {
	dir, cleanup := tempDir()
	defer cleanup()
	sb, _ := boxedpath.New(dir)
	defer sb.Close()

	// Problems are recorded in the Path and survive further manipulation.
	p := sb.Dir(sb.Join("uploads", "../../x"))
	fmt.Println(p)
	fmt.Println(p.Err())

	// Output:
	// [INVALID_PATH]
	// boxedpath: join uploads/../../x: path escapes sandbox
}

func Example_stringsAndPaths() {
	dir, cleanup := tempDir()
	defer cleanup()
	sb, _ := boxedpath.New(dir)
	defer sb.Close()

	// The path methods accept Paths and strings alike. Strings are relative
	// to the sandbox root; absolute strings must lie inside the sandbox.
	img := sb.Join("images", "photo.jpg")
	fmt.Println(img)
	fmt.Println(sb.Join(sb.Root(), "images", "photo.jpg") == img)
	fmt.Println(sb.Join(filepath.Join(dir, "images"), "photo.jpg") == img)

	fmt.Println(sb.Dir(img), sb.Base(img), sb.Ext("images/photo.jpg"))
	rel, _ := sb.Rel("images", "docs/a.txt")
	fmt.Println(filepath.ToSlash(rel))

	// Output:
	// [SANDBOX_ROOT]/images/photo.jpg
	// true
	// true
	// [SANDBOX_ROOT]/images photo.jpg .jpg
	// ../docs/a.txt
}

func Example_multipleSandboxes() {
	dir, cleanup := tempDir()
	defer cleanup()
	for _, d := range []string{"uploads", "reports"} {
		if err := stdos.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			log.Fatal(err)
		}
	}

	uploads, err := boxedpath.New(filepath.Join(dir, "uploads"))
	if err != nil {
		log.Fatal(err)
	}
	defer uploads.Close()
	reports, err := boxedpath.New(filepath.Join(dir, "reports"))
	if err != nil {
		log.Fatal(err)
	}
	defer reports.Close()

	// Each Path belongs to exactly one sandbox, and they cannot be mixed.
	up := uploads.Join("", "a.txt")
	fmt.Println(errors.Is(reports.Join(up, "b").Err(), boxedpath.ErrCrossSandbox))
	fmt.Println(errors.Is(os.Rename(up, reports.Join("", "a.txt")), boxedpath.ErrCrossSandbox))

	// Output:
	// true
	// true
}

func ExampleWithMaxLinkFollows() {
	dir, cleanup := tempDir()
	defer cleanup()

	sb, err := boxedpath.New(dir, boxedpath.WithMaxLinkFollows(5))
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Close()

	fmt.Println(sb.Policy(), sb.MaxLinkFollows())

	// Output:
	// Disallow 5
}
