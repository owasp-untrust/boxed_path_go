package boxedpath_test

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
)

func Example() {
	dir, err := os.MkdirTemp("", "uploads")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	sb, err := boxedpath.New(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Close()

	// A well-behaved name from an untrusted client.
	p, err := sb.Join("report.txt")
	if err != nil {
		log.Fatal(err)
	}
	if err := p.WriteFile([]byte("quarterly numbers"), 0o644); err != nil {
		log.Fatal(err)
	}
	data, err := p.ReadFile()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(p, "=", string(data))

	// A hostile one.
	_, err = sb.Join("../../etc/passwd")
	fmt.Println(errors.Is(err, boxedpath.ErrEscapesSandbox))

	// Output:
	// [SANDBOX_ROOT]/report.txt = quarterly numbers
	// true
}

func ExampleSandbox_Of() {
	dir, _ := os.MkdirTemp("", "box")
	defer os.RemoveAll(dir)
	sb, _ := boxedpath.New(dir)
	defer sb.Close()

	// Absolute paths are accepted when they lie inside the sandbox.
	p, err := sb.Of(filepath.Join(dir, "a", "b.txt"))
	fmt.Println(filepath.ToSlash(p.Rel()), err)

	_, err = sb.Of(filepath.Dir(dir))
	fmt.Println(errors.Is(err, boxedpath.ErrEscapesSandbox))

	// Output:
	// a/b.txt <nil>
	// true
}

func ExamplePath_Parent() {
	dir, _ := os.MkdirTemp("", "box")
	defer os.RemoveAll(dir)
	sb, _ := boxedpath.New(dir)
	defer sb.Close()

	p, _ := sb.Join("a", "b")
	for !p.IsRoot() {
		p = p.Parent()
		fmt.Println(filepath.ToSlash(p.Rel()))
	}

	// Output:
	// a
	// .
}

func ExampleWithMaxLinkFollows() {
	dir, _ := os.MkdirTemp("", "box")
	defer os.RemoveAll(dir)

	sb, err := boxedpath.New(dir, boxedpath.WithMaxLinkFollows(5))
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Close()

	fmt.Println(sb.Policy(), sb.MaxLinkFollows())

	// Output:
	// Disallow 5
}
