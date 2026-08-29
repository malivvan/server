# Examples

Examples for the `github.com/malivvan/server` package. Each example is a
small, runnable `main` package; run it from the module root:

```sh
go run ./examples/<name>
```

The server always serves TLS with an auto-generated self-signed certificate,
so talk to it with `curl -k` (or a client that skips certificate
verification), e.g.:

```sh
curl -k https://localhost:3333/
```

The examples add no new dependencies: they only import the `server` module
itself (`github.com/malivvan/server`, `github.com/malivvan/server/middleware`,
`github.com/malivvan/server/fingerprint`), the HTTP fork
(`github.com/malivvan/http`) and the standard library.

## Routing

- `hello-world` — the classic "hello world": a router with the `RequestID`,
  `Logger` and `Recoverer` middleware and a single `GET /` route.
- `custom-handler` — a custom `Handler` type whose `ServeHTTP` receives an
  `error` from the wrapped handler and answers with `503` when one is
  returned.
- `custom-method` — registers the custom HTTP methods `LINK`, `UNLINK` and
  `WOOHOO` with `server.RegisterMethod` and routes them alongside the
  standard methods.
- `pathvalue` — reads a URL path parameter (`/users/{userID}`) with
  `server.Request.PathValue`.
- `router-walk` — prints the whole routing tree (method + pattern) by
  traversing the router with `server.Walk`.
- `todos-resource` — a small REST-ish service built from struct-based
  subrouters (`usersResource`, `todosResource`) mounted onto a parent router.

## Middleware

- `limits` — `middleware.Timeout` cancels slow handlers after 2.5 seconds
  (or 30 seconds on the `/throttled` group) and `middleware.Throttle(1)`
  limits that path to one in-flight request at a time.
- `logging` — request logging with `middleware.RequestID` +
  `middleware.Logger`: each request is logged with status, size and latency.

## Lifecycle & files

- `graceful` — starts the server in the background and shuts it down
  gracefully (`server.Server.Shutdown`) on `SIGINT`/`SIGTERM`, letting
  in-flight requests (e.g. the 5-second `/slow` handler) finish.
- `fileserver` — serves static files from `./data/` under `/files`, with a
  `301` redirect from `/files` to `/files/`.

## Fingerprinting

- `fingerprint` — returns the complete fingerprint of each request as
  indented JSON: TLS details (JA3, JA4, PeetPrint, SNI, ciphers, ...), the
  HTTP/1 header order, the HTTP/2 Akamai fingerprint or HTTP/3 settings
  fingerprint.
- `fingerprint-summary` — returns a compact JSON summary of the key
  identifiers: JA3, JA4, PeetPrint, the Akamai HTTP/2 fingerprint and the
  HTTP version.
- `fingerprint-tcpip` — passive TCP/IP fingerprinting via
  `server.Server.Device`: IP/TCP header details (TTL, window size, MSS,
  options order, ...) captured with pcap and attached to each request.
  Requires root/libpcap and a real interface name:

  ```sh
  sudo go run ./examples/fingerprint-tcpip -device eth0
  curl -k https://localhost:8443/
  ```

## GeoIP

- `geoip` — automatic MaxMind GeoLite2 lookups via `server.Server.GeoIP`:
  the Country, City and ASN databases are downloaded (tar.gz archives,
  refreshed daily), opened and attached to each request; the handler prints
  the connecting client's City, Country and ASN information as JSON. Needs
  a MaxMind license key for downloads; without one, existing `.mmdb` files
  in `-path` are used:

  ```sh
  go run ./examples/geoip -path ./geoip -license YOUR_LICENSE_KEY
  curl -k https://localhost:8443/
  ```

  The loopback address has no GeoIP record, so local requests report empty
  (`"has_data": false`) records; on a public host the response contains the
  real data for each client IP.

## WebRTC / TURN / STUN

- `webrtc-chat` — a full-mesh WebRTC data-channel chat: TURN (RFC 5766) +
  STUN (RFC 5389) multiplexed with QUIC on one UDP socket and with TLS on
  one TCP socket (`:443` by default), plus a plain-HTTP signaling server
  with a WebAssembly browser client (it additionally depends on pion/turn
  and pion/webrtc, and serves a compiled wasm client). Run it from its
  directory:

  ```sh
  cd examples/webrtc-chat
  go run .            # needs root for :443, or: go run . -addr :8443
  # open http://localhost:8080 in two browser tabs
  ```

  See `examples/webrtc-chat/readme.md` for the full walkthrough, including
  the browser ICE configuration (STUN/TURN URLs and credentials are
  announced to clients through the signaling channel).

- `webrtc-meet` — a text + audio + video meeting on the same
  TURN/STUN/QUIC/TLS and signaling stack: every participant picks a display
  name on join, is dropped into a chat view with a live local video
  preview and one video tile per remote participant, and can mute/unmute
  audio and video on demand and disconnect. Run it from its directory:

  ```sh
  cd examples/webrtc-meet
  go run . -addr :8443
  # open http://localhost:8080 in two browser tabs, pick names, allow the
  # camera/microphone permission prompt
  ```

  See `examples/webrtc-meet/readme.md` for details (media needs a secure
  context: use the `-acme-host`/`-acme-email` flags for real certificates,
  or test on `localhost`).
