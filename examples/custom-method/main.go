package main

import (
	"log"

	"github.com/malivvan/server"
	"github.com/malivvan/server/middleware"
)

func init() {
	server.RegisterMethod("LINK")
	server.RegisterMethod("UNLINK")
	server.RegisterMethod("WOOHOO")
}

func main() {
	r := server.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)
	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("hello world"))
	})
	r.MethodFunc("LINK", "/link", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("custom link method"))
	})
	r.MethodFunc("WOOHOO", "/woo", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("custom woohoo method"))
	})
	r.HandleFunc("/everything", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte("capturing all standard http methods, as well as LINK, UNLINK and WOOHOO"))
	})

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
