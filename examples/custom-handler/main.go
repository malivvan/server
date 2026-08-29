package main

import (
	"errors"
	"log"

	"github.com/malivvan/server"
)

type Handler func(w server.ResponseWriter, r *server.Request) error

func (h Handler) ServeHTTP(w server.ResponseWriter, r *server.Request) {
	if err := h(w, r); err != nil {
		// handle returned error here.
		w.WriteHeader(503)
		w.Write([]byte("bad"))
	}
}

func main() {
	r := server.NewRouter()
	r.Method("GET", "/", Handler(customHandler))

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}

func customHandler(w server.ResponseWriter, r *server.Request) error {
	q := r.URL.Query().Get("err")

	if q != "" {
		return errors.New(q)
	}

	w.Write([]byte("foo"))
	return nil
}
