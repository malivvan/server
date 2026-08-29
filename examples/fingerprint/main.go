// This example dumps the complete fingerprint collected for each incoming
// request: TLS details (JA3, JA4, PeetPrint, negotiated ciphers, SNI, ...),
// the HTTP/1 header order, HTTP/2 Akamai fingerprint or HTTP/3 settings
// fingerprint, and the TCP/IP details when packet capture is enabled.
//
// Try it with a few different clients (curl, a browser, an HTTP/3 client):
//
//	$ curl -k https://localhost:3333/ | head -50
package main

import (
	"log"

	"github.com/malivvan/server"
)

func main() {
	r := server.NewRouter()

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		if r.Fingerprint == nil {
			w.Write([]byte("no fingerprint captured for this request"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(r.Fingerprint.ToJson()))
	})

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
