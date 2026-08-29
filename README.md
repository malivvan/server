# server [![godoc](https://godoc.org/github.com/malivvan/server?status.svg)](https://godoc.org/github.com/malivvan/server) ![test](https://github.com/malivvan/server/workflows/test/badge.svg) [![Coverage Status](https://coveralls.io/repos/github/malivvan/server/badge.svg?branch=master)](https://coveralls.io/github.com/malivvan/server?branch=master) [![Release](https://img.shields.io/github/v/release/malivvan/server.svg?sort=semver)](https://github.com/malivvan/server/releases/latest) [![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`server` multiplexes **one TCP socket and one UDP socket** into every
protocol it serves, so a single deployment can listen on `:443` for all of
it at once:

| Socket | Protocols |
|---|---|
| TCP | HTTP/1.x, HTTP/2, WebSocket, TLS, **TURN over TCP (RFC 6062)**, **STUN over TCP** |
| UDP | HTTP/3 (QUIC), WebTransport, **TURN (RFC 5766)**, **STUN (RFC 5389)** |

The multiplexing is done with the
[`netmux`](https://github.com/malivvan/netmux) package (see its README for
the matcher semantics): STUN Binding requests (top two bits `00`), TURN
messages and QUIC packets (fixed bit `0x40` set) are split on the UDP
socket, and STUN-formatted connections are split from TLS on the TCP
socket. TURN `ChannelData` messages share the QUIC short-header first-byte
range; the built-in matchers route them to TURN by their exact length
field, and the QUIC matcher yields that shape to TURN.

Every HTTP request (h1/h2/h3) is dispatched to a `Handler` with its full
fingerprint attached (JA3/JA4/PeetPrint TLS fingerprints, HTTP/1 header
order, HTTP/2 and HTTP/3 settings fingerprints, passive TCP/IP
fingerprinting).

## TURN and STUN

Both are opt-in through configuration fields on `Server`. When `TURN` is
set, the built-in TURN server (powered by
[`pion/turn`](https://github.com/pion/turn) v5) starts on the server's UDP
and TCP sockets; when `STUN` is set, a Binding responder (powered by
[`pion/stun`](https://github.com/pion/stun) v3) starts on the same sockets:

```go
srv := server.NewServer(":443")

srv.QUIC = &quic.Config{} // optional: HTTP/3 shares the UDP socket

srv.TURN = &server.TURNConfig{
	ServerConfig: turn.ServerConfig{
		Realm: "example.com",
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if key, ok := users[ra.Username]; ok {
				return ra.Username, key, true // turn.GenerateAuthKey(username, realm, password)
			}
			return "", nil, false
		},
	},
	// Announced to clients as the relay address:
	RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
		RelayAddress: net.ParseIP("203.0.113.7"),
		Address:      "0.0.0.0",
	},
}

srv.STUN = &server.STUNConfig{Realm: "example.com"} // optional AuthHandler for authenticated Binding

log.Fatal(srv.ListenAndServe())
```

The configuration is compatible with browser WebRTC ICE setups like:

```js
const pc = new RTCPeerConnection({
    iceServers: [
        { urls: "stun:example.com:443" },
        {
            urls: [
                "turn:example.com:443?transport=udp",
                "turn:example.com:443?transport=tcp",
            ],
            username: "user",
            credential: "pass",
        },
    ],
});
```

Browsers use the standard long-term credential flow (401 + `REALM` +
`NONCE`, then a retry with `MESSAGE-INTEGRITY`), which the pion TURN
server handles; Binding requests are answered with `XOR-MAPPED-ADDRESS`,
which is what ICE srflx candidate gathering expects. When `STUN` is nil
and `TURN` is set, the TURN server answers Binding requests itself.

If `RelayAddressGenerator` is left nil, the server derives one from a
concrete IP in `Addr` (or on the bound socket); a wildcard `Addr` like
`:443` therefore requires an explicit generator.

See [`examples/webrtc-chat`](examples/webrtc-chat/readme.md) for a complete
browser-based WebRTC demo (full-mesh data channels with a WebAssembly
client), and [`examples/webrtc-meet`](examples/webrtc-meet/readme.md) for a
text + audio + video meeting variant.

## Getting started

```sh
go get github.com/malivvan/server
```

```go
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

	srv := server.NewServer(":443")
	srv.Handler = r
	log.Fatal(srv.ListenAndServe())
}
```

The server always speaks TLS with an auto-generated self-signed certificate
per SNI host (unless `TLS` or `ACME` is set), so test it with
`curl -k https://localhost:443/`.

More examples live in [`examples/`](examples/README.md): routing,
middleware, files, fingerprints, graceful shutdown and the TURN/STUN
WebRTC demo.
