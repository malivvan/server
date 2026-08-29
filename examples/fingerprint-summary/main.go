// This example returns a compact JSON summary of the most commonly used
// fingerprint identifiers for each request: JA3, JA4, PeetPrint, the Akamai
// HTTP/2 fingerprint and the HTTP version.
//
//	$ curl -k https://localhost:3333/
package main

import (
	"log"

	"github.com/malivvan/server"
	"github.com/malivvan/server/fingerprint"
)

func main() {
	r := server.NewRouter()

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		res := fingerprint.SmallResponse{}
		if fp := r.Fingerprint; fp != nil {
			if fp.TLS != nil {
				res.JA3 = fp.TLS.JA3
				res.JA3Hash = fp.TLS.JA3Hash
				res.JA4 = fp.TLS.JA4
				res.JA4_r = fp.TLS.JA4_r
				res.PeetPrint = fp.TLS.PeetPrint
				res.PeetPrintHash = fp.TLS.PeetPrintHash
			}
			if fp.Http2 != nil {
				res.Akamai = fp.Http2.AkamaiFingerprint
				res.AkamaiHash = fp.Http2.AkamaiFingerprintHash
			}
			res.HTTPVersion = fp.HTTPVersion
		}

		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(res.ToJson()))
	})

	srv := server.NewServer(":3333")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
