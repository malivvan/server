package main

import (
	"fmt"
	"log"
	"strings"

	"github.com/malivvan/server"
)

func main() {
	r := server.NewRouter()
	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("root."))
	})

	r.Route("/road", func(r server.Router) {
		r.Get("/left", func(w server.ResponseWriter, r *server.Request) {
			w.Write([]byte("left road"))
		})
		r.Post("/right", func(w server.ResponseWriter, r *server.Request) {
			w.Write([]byte("right road"))
		})
	})

	r.Put("/ping", Ping)

	walkFunc := func(method string, route string, handler server.Handler, middlewares ...func(server.Handler) server.Handler) error {
		route = strings.ReplaceAll(route, "/*/", "/")
		fmt.Printf("%s %s\n", method, route)
		return nil
	}

	if err := server.Walk(r, walkFunc); err != nil {
		fmt.Printf("Logging err: %s\n", err.Error())
	}

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}

// Ping returns pong
func Ping(w server.ResponseWriter, r *server.Request) {
	w.Write([]byte("pong"))
}
