# webrtc-meet

A text + audio + video meeting on top of the `server` package. One
`server.Server` multiplexes four protocols on a single UDP port and a single
TCP port (default `:443`):

| Socket | Protocols (one socket, split by the netmux matchers) |
|---|---|
| UDP `:443` | QUIC (HTTP/3), **TURN** (RFC 5766), **STUN** (RFC 5389) |
| TCP `:443` | TLS (HTTP/1 + HTTP/2), **TURN over TCP** (RFC 6062), **STUN over TCP** |

A second, plain-HTTP server on `:8080` serves the browser client
(`wasm/index.html`) and the WebSocket signaling endpoint
(`/signalingserver`) that relays join/offer/answer/ICE messages between
participants. The same page and endpoint are also mounted on the TLS server,
so the page can be opened over HTTPS (required for camera/microphone access
on non-localhost hosts).

## How it works

1. Every participant enters a **display name** and presses **Join the
   meeting**. The signaling server assigns an ID, announces the participant
   to everyone else, and sends the ICE configuration (STUN/TURN URLs and
   credentials) in the `welcome` message.
2. The browser acquires the **camera and microphone** (`getUserMedia`) and
   shows a local preview.
3. The participants form a **full mesh**: one `RTCPeerConnection` per
   participant, carrying the audio/video tracks in both directions plus one
   `chat` data channel per peer. To avoid offer/answer glare, the peer with
   the lexicographically smaller signaling ID is the offerer for each pair.
4. Each remote participant appears as a **video tile** labeled with their
   name; the **chat** panel exchanges text over the data channels.
5. **Mute audio** / **Disable video** toggle the local tracks on demand
   (the browser sends silence/black frames while disabled). **Disconnect**
   stops the camera and microphone, closes every peer connection and leaves
   the meeting.

## Run it

From the module root:

```sh
go run ./examples/webrtc-meet
```

`-addr :443` is the default and needs root (or `CAP_NET_BIND_SERVICE`) on
Linux. For an unprivileged test run, pick any other port:

```sh
go run ./examples/webrtc-meet -addr :8443
```

Then open **http://localhost:8080** in two (or more) browser tabs:

1. Enter a display name in each tab and press **Join the meeting**.
2. Allow the camera/microphone permission prompt in each tab.
3. The tabs connect automatically: you see the other participant's video
   and can chat. Try muting audio, disabling video, and disconnecting.

`localhost` counts as a secure context, so `http://localhost:8080` can use
the camera. On a remote host the page must be served over HTTPS — run with
real certificates (e.g. `srv.sovv.net`):

```sh
go run ./examples/webrtc-meet -addr :443 \
  -acme-email you@example.com -acme-host srv.sovv.net \
  -turn-ip 1.2.3.4
```

and open **https://srv.sovv.net/** (the TLS server serves the same page and
signaling endpoint; the client derives `wss://` from the page's protocol).
Without `-acme-email` the server uses a self-signed certificate.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `:443` | TURN/STUN/QUIC/TLS address (one UDP + one TCP socket) |
| `-signaling` | `:8080` | HTTP address serving the wasm page and WebSocket signaling |
| `-turn-ip` | host of `-addr`, else first non-loopback IPv4 | IP announced for TURN relay addresses |
| `-user` | `user` | TURN username (announced to clients) |
| `-pass` | `pass` | TURN password (announced to clients) |
| `-realm` | `webrtc-meet` | TURN realm |
| `-acme-email` | `` | ACME account email; enables automatic TLS certificates |
| `-acme-host` | `` | ACME host name to obtain a certificate for |

`-turn-ip` is the address peers will actually send media to: set it to the
server's public IP when clients are not on the same host.

## Rebuilding the WASM client

The committed `wasm/main.wasm` and `wasm/wasm_exec.js` are prebuilt; rebuild
after changing `wasm/main.go` with:

```sh
cd examples/webrtc-meet
GOOS=js GOARCH=wasm go build -o wasm/main.wasm ./wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" wasm/wasm_exec.js
```

## Implementation notes

- The browser's WebRTC/media APIs are promise-based, and blocking on a JS
  promise from a `js.FuncOf` event-handler goroutine deadlocks the Go wasm
  runtime (see the package comment in `wasm/main.go`). All SDP, ICE and
  `getUserMedia` work therefore runs on spawned goroutines.
- pion/webrtc's js build exposes the raw browser `RTCPeerConnection` via
  `PeerConnection.JSValue()` but has no media abstraction, so tracks are
  added (`addTrack`) and received (`ontrack`) through `syscall/js`
  directly.
- Muting toggles `MediaStreamTrack.enabled`; disconnecting stops all local
  tracks and closes every peer connection.
