// This example demonstrates passive TCP/IP fingerprinting: set the server's
// SniffDevice to a real network interface and the server captures packets
// destined for the TLS port on that interface, attaching the IP/TCP header
// details (window size, MSS, TTL, options order, ...) to each request.
//
// Packet capture needs elevated privileges (root) and a real device name:
//
//	$ sudo go run ./examples/fingerprint-tcpip -device eth0
//	$ curl -k https://localhost:8443/
//
// The TCP/IP fingerprint is keyed by "sourceIP:sourcePort", so the curl
// client must be reachable through the sniffed interface (use -device lo and
// curl https://localhost:8443/ for a quick local test).
package main

import (
	"encoding/json"
	"flag"
	"log"

	"github.com/malivvan/server"
)

func main() {
	device := flag.String("device", "", "network interface to capture packets on (e.g. eth0, lo)")
	flag.Parse()

	r := server.NewRouter()

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Fingerprint == nil || r.Fingerprint.TCPIP == nil {
			w.Write([]byte("{\"error\":\"no TCP/IP fingerprint captured - is SniffDevice set to a valid interface?\"}\n"))
			return
		}
		b, err := json.MarshalIndent(r.Fingerprint.TCPIP, "", "  ")
		if err != nil {
			w.Write([]byte("{\"error\":\"failed to marshal TCP/IP fingerprint\"}\n"))
			return
		}
		w.Write(append(b, '\n'))
	})

	srv := server.NewServer(":8443")
	srv.Handler = r
	srv.SniffDevice = *device
	log.Fatal(srv.ListenAndServe())
}
