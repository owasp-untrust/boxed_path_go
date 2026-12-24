// Command safeserve is a minimal HTTP file store that accepts file names
// from untrusted clients and confines them to one directory with boxedpath.
//
// It is written exactly as it would be with the standard library, except
// that path/filepath gives way to a sandbox value and the os import comes
// from boxed_path_go.
//
// Usage:
//
//	go run ./examples/safeserve -root ./data -addr localhost:8080
//
// Then:
//
//	curl -T notes.txt localhost:8080/files/notes.txt          # store
//	curl localhost:8080/files/notes.txt                       # fetch
//	curl localhost:8080/files/..%2f..%2fetc%2fpasswd          # 403 Forbidden
package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"net/http"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
	"github.com/owasp-untrust/boxed_path_go/os"
)

// maxUpload bounds the size of a stored file.
const maxUpload = 10 << 20

func main() {
	root := flag.String("root", ".", "directory to serve and store files in")
	addr := flag.String("addr", "localhost:8080", "address to listen on")
	flag.Parse()

	// The sandbox lives as long as the server and is shared by all
	// requests.
	sb, err := boxedpath.New(*root)
	if err != nil {
		log.Fatal(err)
	}
	defer sb.Close()

	h := &handler{sb: sb}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /files/{name...}", h.get)
	mux.HandleFunc("PUT /files/{name...}", h.put)

	log.Printf("serving on http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

type handler struct {
	sb *boxedpath.Sandbox
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	p := h.sb.Join(h.sb.Root(), r.PathValue("name"))

	data, err := os.ReadFile(p)
	if err != nil {
		fail(w, p, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

func (h *handler) put(w http.ResponseWriter, r *http.Request) {
	p := h.sb.Join(h.sb.Root(), r.PathValue("name"))

	// Reject a bad name before reading the body. This is optional: the
	// file operations below would report the same error.
	if err := p.Err(); err != nil {
		fail(w, p, err)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUpload))
	if err != nil {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := os.MkdirAll(h.sb.Dir(p), 0o750); err != nil {
		fail(w, p, err)
		return
	}
	if err := os.WriteFile(p, data, 0o640); err != nil {
		fail(w, p, err)
		return
	}
	log.Printf("stored %v (%d bytes)", p, len(data))
	w.WriteHeader(http.StatusCreated)
}

// fail answers a failed request without disclosing internals. Errors and
// Paths name files only relative to the sandbox, so both are safe to log.
func fail(w http.ResponseWriter, p boxedpath.Path, err error) {
	switch {
	case errors.Is(err, boxedpath.ErrInvalidPath):
		log.Printf("rejected: %v", err)
		http.Error(w, "invalid file name", http.StatusBadRequest)
	case errors.Is(err, boxedpath.ErrEscapesSandbox):
		log.Printf("blocked: %v", err)
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, os.ErrNotExist):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		log.Printf("%v: %v", p, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
