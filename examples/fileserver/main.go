// This example demonstrates how to serve static files from your filesystem.
//
// Boot the server:
//
//	$ go run ./examples/fileserver
//
// Client requests (the server speaks HTTPS with a self-signed certificate):
//
//	$ curl -k https://localhost:3333/files/
//	<pre>
//	<a href="notes.txt">notes.txt</a>
//	</pre>
//
//	$ curl -k https://localhost:3333/files/notes.txt
//	Notessszzz
package main

import (
	"log"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/malivvan/http"
	"github.com/malivvan/server"
	"github.com/malivvan/server/middleware"
)

func main() {
	r := server.NewRouter()
	r.Use(middleware.Logger)

	// Index handler
	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("hi"))
	})

	// Create a route along /files that will serve contents from
	// the ./data/ folder.
	_, filename, _, _ := runtime.Caller(0)
	filesDir := http.Dir(filepath.Join(filepath.Dir(filename), "data"))
	FileServer(r, "/files", filesDir)

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}

// FileServer conveniently sets up a http.FileServer handler to serve
// static files from a http.FileSystem.
func FileServer(r server.Router, path string, root http.FileSystem) {
	if strings.ContainsAny(path, "{}*") {
		panic("FileServer does not permit any URL parameters.")
	}

	if path != "/" && path[len(path)-1] != '/' {
		redirectTo := path + "/"
		r.Get(path, func(w server.ResponseWriter, r *server.Request) {
			http.RedirectHandler(redirectTo, 301).ServeHTTP(w, r.Request)
		})
		path = redirectTo
	}
	path += "*"

	r.Get(path, func(w server.ResponseWriter, r *server.Request) {
		rctx := server.RouteContext(r.Context())
		pathPrefix := strings.TrimSuffix(rctx.RoutePattern(), "/*")
		fs := http.StripPrefix(pathPrefix, http.FileServer(root))
		fs.ServeHTTP(w, r.Request)
	})
}
