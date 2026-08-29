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
	r.Use(middleware.Recoverer)

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("hello world"))
	})

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
