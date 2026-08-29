// This example demonstrates request logging with the built-in
// middleware.Logger. Each request gets a RequestID (middleware.RequestID)
// and is logged to stderr with the status code, response size and latency.
package main

import (
	"log"

	"github.com/malivvan/server"
	"github.com/malivvan/server/middleware"
)

func main() {
	r := server.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("root."))
	})

	r.Get("/hello/{name}", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("hello " + r.PathValue("name")))
	})

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
