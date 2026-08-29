// Command webrtc-chat runs a full-mesh WebRTC demo on top of the server package:
//
//   - a TURN (RFC 5766) + STUN (RFC 5389) server multiplexed with QUIC on
//     the UDP socket of -addr (default :443), and with TLS on the TCP socket
//     of the same address — the same port browsers use for WebRTC ICE;
//   - a plain-HTTP signaling server on -signaling (default :8080) that
//     serves the wasm/ browser client and relays WebSocket offer/answer/ICE
//     messages between peers.
//
// Open http://localhost:8080 in two or more browser tabs, connect both, and
// exchange data-channel messages. The browser client gathers ICE candidates
// through the STUN/TURN endpoints on :443 (both UDP and TCP transports).
package main

import (
	"context"
	"embed"
	"flag"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/quic"
	"github.com/malivvan/server"
	"github.com/malivvan/server/autocert"
	"github.com/pion/turn/v5"
)

//go:embed wasm
var _wasmFS embed.FS

func wasmIndex() string {
	f, err := _wasmFS.Open("wasm/index.html")
	if err != nil {
		log.Fatalf("failed to open wasm/index.html: %v", err)
	}
	defer f.Close()
	data, err := fs.ReadFile(_wasmFS, "wasm/index.html")
	if err != nil {
		log.Fatalf("failed to read wasm/index.html: %v", err)
	}
	return string(data)
}

func wasmFS() http.FileSystem {
	fsys, err := fs.Sub(_wasmFS, "wasm")
	if err != nil {
		log.Fatalf("failed to create wasm sub filesystem: %v", err)
	}
	return http.FS(fsys)
}

func main() {
	addr := flag.String("addr", ":443", "TURN/STUN/QUIC/TLS address: one UDP and one TCP socket are multiplexed here")
	signaling := flag.String("signaling", ":8080", "plain-HTTP address for the signaling server and the wasm client page")
	turnIP := flag.String("turn-ip", "", "IP announced to clients for TURN relays (defaults to the host of -addr, or the first non-loopback IPv4)")
	user := flag.String("user", "user", "TURN username announced to browser clients")
	pass := flag.String("pass", "pass", "TURN password announced to browser clients")
	realm := flag.String("realm", "webrtc", "TURN realm")
	flag.Parse()

	relayIP := net.ParseIP(*turnIP)
	if relayIP == nil {
		relayIP = defaultTurnIP(*addr)
	}
	log.Printf("TURN relays announced as %s", relayIP)

	users := map[string][]byte{}
	users[*user] = turn.GenerateAuthKey(*user, *realm, *pass)

	// Signaling hub + wasm client page. The same handlers are mounted on
	// the plain-HTTP signaling server (used by browsers) and on the TLS
	// server (for curl and non-browser clients).
	hub := newHub(iceServersFor(*addr, relayIP.String(), *user, *pass))
	httpMux := http.NewServeMux()
	httpMux.Handle("/signalingserver", hub)
	httpMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Write([]byte(wasmIndex()))
			return
		}
		http.FileServer(wasmFS()).ServeHTTP(w, r)
	})

	router := server.NewRouter()
	router.Get("/signalingserver", hub.ServeServerHTTP)
	router.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Write([]byte(wasmIndex()))
	})
	router.Get("/*", func(w server.ResponseWriter, r *server.Request) {
		http.FileServer(wasmFS()).ServeHTTP(w, r.Request)
	})

	// One Server on :443 multiplexes QUIC, TURN and STUN on the UDP socket
	// and TLS, TURN-TCP and STUN-TCP on the TCP socket.
	srv := server.NewServer(*addr)
	////////////////////////////////////////////////////////////
	acmeStore, err := autocert.NewFileStore("./certs")
	if err != nil {
		log.Fatalf("failed to create ACME file store: %v", err)
	}
	srv.ACME = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Store:      acmeStore,
		Email:      "malivvan@gmail.com",
		HostPolicy: autocert.HostWhitelist("srv.sovv.net"),
	}
	srv.TLS = srv.ACME.TLSConfig()
	///////////////////////////////////////////////////////////

	srv.QUIC = &quic.Config{}
	srv.TURN = &server.TURNConfig{
		ServerConfig: turn.ServerConfig{
			Realm: *realm,
			AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
				if key, ok := users[ra.Username]; ok {
					return ra.Username, key, true
				}
				return "", nil, false
			},
		},
		RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
			RelayAddress: relayIP,
			Address:      "0.0.0.0",
		},
	}
	srv.STUN = &server.STUNConfig{Realm: *realm}
	srv.Handler = router

	sigSrv := &http.Server{
		Addr:              *signaling,
		Handler:           httpMux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		log.Printf("TURN+STUN+QUIC+TLS listening on %s (UDP+TCP)", *addr)
		errCh <- srv.ListenAndServe()
	}()
	go func() {
		log.Printf("signaling server listening on http://%s", *signaling)
		errCh <- sigSrv.ListenAndServe()
	}()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigs:
		log.Printf("received %s, shutting down", sig)
	case err := <-errCh:
		if err != nil {
			log.Fatal(err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = sigSrv.Shutdown(shutdownCtx)
	_ = srv.Shutdown(shutdownCtx)
}

// defaultTurnIP picks the relay IP advertised to clients when -turn-ip is
// not set: the host of -addr when it is a concrete IP, otherwise the first
// non-loopback IPv4 of the machine, otherwise loopback.
func defaultTurnIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
			return ip
		}
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipnet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					return ip4
				}
			}
		}
	}
	return net.IPv4(127, 0, 0, 1)
}
