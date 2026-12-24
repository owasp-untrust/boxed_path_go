// Command safeserve is a minimal HTTP file store that accepts file names
// from untrusted clients and confines them to one directory with boxedpath.
//
// Usage:
//
//	go run ./examples/safeserve -root ./data -addr localhost:8080
//
// Then:
//
//	curl -T notes.txt  localhost:8080/files/notes.txt     # store
//	curl               localhost:8080/files/notes.txt     # fetch
//	curl --path-as-is  localhost:8080/files/../../etc/passwd  # rejected
package main

import (
	"errors"
	"flag"
	"io"
	"io/fs"
	"log"
	"net/http"

	boxedpath "github.com/owasp-untrust/boxed_path_go"
)

// maxUpload bounds the size of a stored file.
const maxUpload = 10 << 20

func main() {
	root := flag.String("root", ".", "directory to serve and store files in")
	addr := flag.String("addr", "localhost:8080", "address to listen on")
	flag.Parse()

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
	p, ok := h.path(w, r)
	if !ok {
		return
	}
	data, err := p.ReadFile()
	if err != nil {
		h.fail(w, p, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

func (h *handler) put(w http.ResponseWriter, r *http.Request) {
	p, ok := h.path(w, r)
	if !ok {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUpload))
	if err != nil {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := p.Parent().MkdirAll(0o750); err != nil {
		h.fail(w, p, err)
		return
	}
	if err := p.WriteFile(data, 0o640); err != nil {
		h.fail(w, p, err)
		return
	}
	log.Printf("stored %v (%d bytes)", p, len(data))
	w.WriteHeader(http.StatusCreated)
}

// path converts the untrusted name in the request into a sandboxed Path,
// answering 400 Bad Request if it is not acceptable.
func (h *handler) path(w http.ResponseWriter, r *http.Request) (boxedpath.Path, bool) {
	name := r.PathValue("name")
	p, err := h.sb.Join(name)
	if err != nil {
		// err names only the sandbox-relative path, so it is safe to log.
		log.Printf("rejected %q: %v", name, err)
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return boxedpath.Path{}, false
	}
	return p, true
}

// fail answers a failed file operation without disclosing internals.
func (h *handler) fail(w http.ResponseWriter, p boxedpath.Path, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, boxedpath.ErrEscapesSandbox):
		log.Printf("blocked %v: %v", p, err)
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		log.Printf("%v: %v", p, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
