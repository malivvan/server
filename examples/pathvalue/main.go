package main

import (
	"fmt"
	"log"

	"github.com/malivvan/server"
)

func main() {
	r := server.NewRouter()

	// Registering a handler that retrieves a path parameter using PathValue
	r.Get("/users/{userID}", pathValueHandler)

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}

// pathValueHandler retrieves a URL parameter using PathValue and writes it to the response.
func pathValueHandler(w server.ResponseWriter, r *server.Request) {
	userID := r.PathValue("userID")

	// Respond with the extracted userID
	w.Write([]byte(fmt.Sprintf("User ID: %s", userID)))
}
