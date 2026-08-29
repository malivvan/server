// This example demonstrates a project structure that defines a subrouter and its
// handlers on a struct, and mounting them as subrouters to a parent router.
// See also _examples/rest for an in-depth example of a REST service, and apply
// those same patterns to this structure.
package main

import (
	"log"

	"github.com/malivvan/server"
	"github.com/malivvan/server/middleware"
)

func main() {
	r := server.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.ClientIPFromRemoteAddr)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("."))
	})

	r.Mount("/users", usersResource{}.Routes())
	r.Mount("/todos", todosResource{}.Routes())

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
