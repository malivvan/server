# webrtc-chat

A full-mesh WebRTC demo on top of the `server` package. One `server.Server`
multiplexes four protocols on a single UDP port and a single TCP port
(default `:443`):

| Socket | Protocols (one socket, split by the netmux matchers) |
|---|---|
| UDP `:443` | QUIC (HTTP/3), **TURN** (RFC 5766), **STUN** (RFC 5389) |
| TCP `:443` | TLS (HTTP/1 + HTTP/2), **TURN over TCP** (RFC 6062), **STUN over TCP** |

A second, plain-HTTP server on `:8080` serves the browser client
(`wasm/index.html`) and the WebSocket signaling endpoint
(`/signalingserver`) that relays offer/answer/ICE messages between peers.

## Run it

From the module root:

```sh
go run ./examples/webrtc-chat
```

`-addr :443` is the default and needs root (or `CAP_NET_BIND_SERVICE`) on
Linux. For an unprivileged test run, pick any other port:

```sh
go run ./examples/webrtc-chat -addr :8443
```

Then open **http://localhost:8080** in two (or more) browser tabs:

1. Press **Connect to signaling server** in both tabs. Each tab gets an ID
   and the ICE configuration (STUN/TURN URLs and credentials) in its
   `welcome` message, and sees the other tabs in the peer list.
2. In one tab, enter the other tab's peer ID and press **Offer data
   channel**. The offer/answer/ICE exchange runs over the signaling
   WebSocket; incoming offers are answered automatically.
3. Once the data channel is open, type a message and **Send to all peers**.
   The data flows peer-to-peer; ICE candidates were gathered through the
   STUN/TURN endpoints on `:443` (UDP first, with TURN/TCP available as the
   fallback), so the demo also works across NATs when you run the server on
   a reachable host.

The logs on the page show the signaling flow, the peer connection state and
every received data-channel message.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `:443` | TURN/STUN/QUIC/TLS address (one UDP + one TCP socket) |
| `-signaling` | `:8080` | plain-HTTP address serving the wasm page and WebSocket signaling |
| `-turn-ip` | host of `-addr`, else first non-loopback IPv4 | IP announced for TURN relay addresses |
| `-user` | `user` | TURN username (announced to clients) |
| `-pass` | `pass` | TURN password (announced to clients) |
| `-realm` | `webrtc` | TURN realm |

`-turn-ip` is the address peers will actually send media to: set it to the
server's public IP when clients are not on the same host.

## Server configuration used

```go
srv := server.NewServer(*addr)
srv.QUIC = &quic.Config{} // HTTP/3 shares the UDP socket with TURN/STUN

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
```

Browser ICE compatibility notes:

- Browsers perform the standard long-term credential flow (first `Allocate`
  answered with 401 + `REALM` + `NONCE`, then a retry with
  `MESSAGE-INTEGRITY`), which the pion TURN server handles as long as
  `AuthHandler` returns `turn.GenerateAuthKey(username, realm, password)`.
- The same port answers plain `Binding` requests (STUN) and TURN requests;
  the demux routes Binding requests to the STUN responder and everything
  else STUN-shaped plus `ChannelData` to the TURN server.
- `turn:...?transport=tcp` (RFC 6062) is served on the same TCP socket that
  carries TLS, thanks to the netmux connection matchers.

## Rebuilding the WASM client

The committed `wasm/main.wasm` and `wasm/wasm_exec.js` are prebuilt; rebuild
after changing `wasm/main.go` with:

```sh
cd examples/webrtc-chat
GOOS=js GOARCH=wasm go build -o wasm/main.wasm ./wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" wasm/wasm_exec.js
```
