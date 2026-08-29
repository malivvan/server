package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/http/http2"
	"github.com/malivvan/http/http2/hpack"
	"github.com/malivvan/http/httptest"
	"github.com/malivvan/netmux"
	"github.com/malivvan/quic"
	"github.com/malivvan/tls"
	"github.com/malivvan/server/fingerprint"
	"github.com/malivvan/server/session"
)

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

func TestParseHTTP1Malformed(t *testing.T) {
	// Malformed requests must not leave Http1 nil: parseHTTP1 must always
	// attach an Http1Details struct so later steps can read its headers.
	malformed := [][]byte{
		{},                          // empty body
		[]byte("GET /path\r\n\r\n"), // missing HTTP version token
		[]byte("GARBAGE"),           // no CRLF at all
	}
	for _, raw := range malformed {
		req := parseHTTP1(raw)
		if req.Http1 == nil {
			t.Fatalf("expected Http1 to be set for malformed request %q", raw)
		}
	}
}

func TestAttachTCPIP(t *testing.T) {
	srv := NewServer("")
	defer srv.Close()

	// Simulate a captured TCP/IP fingerprint for the client.
	srv.tcpFingerprints.Store("192.0.2.1:54321", fingerprint.TCPIPDetails{
		DstPort: 443,
		SrcPort: 54321,
		IP:      fingerprint.IPDetails{SrcIP: "192.0.2.1", TTL: 57, IPVersion: 4},
		TCP:     fingerprint.TCPDetails{Window: 65535, MSS: 1460, Options: "MSS,Nop", OptionsOrder: "2,1"},
	})

	// Matching remote address: the fingerprint is attached.
	req := &fingerprint.Request{}
	srv.attachTCPIP(req, "192.0.2.1:54321")
	if req.TCPIP == nil {
		t.Fatal("expected TCPIP to be attached for a matching remote address")
	}
	if req.TCPIP.IP.TTL != 57 || req.TCPIP.TCP.MSS != 1460 {
		t.Fatalf("unexpected TCPIP details: %+v", req.TCPIP)
	}

	// Non-matching remote address: nothing is attached.
	req2 := &fingerprint.Request{}
	srv.attachTCPIP(req2, "198.51.100.9:1234")
	if req2.TCPIP != nil {
		t.Fatal("expected no TCPIP for an unknown remote address")
	}
}

func TestPeetPrintGREASESignatureAlgorithms(t *testing.T) {
	// GREASE signature algorithms are flagged as GREASE in the PeetPrint
	// fingerprint, real values keep their numeric form.
	fp, _ := fingerprint.CalculatePeetPrint(fingerprint.ClientHello{
		SignatureAlgorithms: []int{0x0a0a, 1027, 2052},
		SupportedProtocols:  []string{"h2"},
	}, fingerprint.JA3Calculating{
		PeetPrintExtensions: []string{},
		PeetPrintCiphers:    []string{},
		PeetPrintCurves:     []string{},
	})
	parts := strings.Split(fp, "|")
	if len(parts) != 8 || parts[3] != "GREASE-1027-2052" {
		t.Fatalf("signature algorithms segment = %q in %q", parts[3], fp)
	}
}

func TestH2ResponseWriter(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	fr := http2.NewFramer(server, server)
	go func() {
		w := &h2ResponseWriter{fr: fr, streamID: 3, header: make(http.Header)}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("hello"))
		w.finish()
	}()

	cfr := http2.NewFramer(client, client)
	gotStatus := ""
	var gotData []byte
	endStream := false
	for i := 0; i < 4 && !endStream; i++ {
		f, err := cfr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f := f.(type) {
		case *http2.HeadersFrame:
			decoded := decodeHeaderBlockForTest(t, f.HeaderBlockFragment())
			for _, h := range decoded {
				if strings.HasPrefix(h, ":status") {
					gotStatus = strings.TrimSpace(strings.TrimPrefix(h, ":status:"))
				}
			}
		case *http2.DataFrame:
			gotData = append(gotData, f.Data()...)
			if f.StreamEnded() {
				endStream = true
			}
		}
	}
	if gotStatus != "201" {
		t.Fatalf("status = %q, want 201", gotStatus)
	}
	if string(gotData) != "hello" {
		t.Fatalf("data = %q, want %q", gotData, "hello")
	}
	if !endStream {
		t.Fatal("expected END_STREAM")
	}
}

// h2ResponseHeadersForTest writes an H2 response through the framer and
// returns the HPACK-decoded header fields of the HEADERS frame.
func h2ResponseHeadersForTest(t *testing.T, w *h2ResponseWriter) []hpack.HeaderField {
	t.Helper()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	w.fr = http2.NewFramer(server, server)
	cfr := http2.NewFramer(client, client)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.WriteHeader(http.StatusOK)
		w.finish()
	}()
	// Read HEADERS, DATA and GOAWAY so the writer goroutine never blocks on
	// the pipe after the test is done. The HEADERS block must be decoded
	// before subsequent reads: the framer reuses its read buffer.
	var fields []hpack.HeaderField
	for i := 0; i < 3; i++ {
		f, err := cfr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if hf, ok := f.(*http2.HeadersFrame); ok {
			d := hpack.NewDecoder(4096, func(hf hpack.HeaderField) {})
			fields, err = d.DecodeFull(hf.HeaderBlockFragment())
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	<-done
	return fields
}

func TestH2ResponseWriterAltSvc(t *testing.T) {
	altSvcValue := func(fields []hpack.HeaderField) string {
		for _, f := range fields {
			if f.Name == "alt-svc" {
				return f.Value
			}
		}
		return ""
	}

	t.Run("adds alt-svc when configured", func(t *testing.T) {
		got := altSvcValue(h2ResponseHeadersForTest(t, &h2ResponseWriter{
			streamID: 3,
			header:   make(http.Header),
			altSvc:   `h3=":443"; ma=2592000`,
		}))
		if got != `h3=":443"; ma=2592000` {
			t.Fatalf("alt-svc = %q, want %q", got, `h3=":443"; ma=2592000`)
		}
	})

	t.Run("respects handler-set alt-svc", func(t *testing.T) {
		w := &h2ResponseWriter{streamID: 3, header: make(http.Header), altSvc: `h3=":443"; ma=2592000`}
		w.Header().Set("Alt-Svc", `h3=":9999"; ma=60`)
		got := altSvcValue(h2ResponseHeadersForTest(t, w))
		if got != `h3=":9999"; ma=60` {
			t.Fatalf("alt-svc = %q, want handler value %q", got, `h3=":9999"; ma=60`)
		}
	})

	t.Run("no alt-svc when not configured", func(t *testing.T) {
		if got := altSvcValue(h2ResponseHeadersForTest(t, &h2ResponseWriter{streamID: 3, header: make(http.Header)})); got != "" {
			t.Fatalf("unexpected alt-svc header %q", got)
		}
	})
}

func TestAltSvcHeader(t *testing.T) {
	srv := NewServer("127.0.0.1:8443")
	if v := srv.altSvc(); v != "" {
		t.Fatalf("altSvc() with QUIC disabled = %q, want empty", v)
	}

	srv.QUIC = &quic.Config{}
	if v := srv.altSvc(); v != `h3=":8443"; ma=2592000` {
		t.Fatalf("altSvc() with Addr fallback = %q, want %q", v, `h3=":8443"; ma=2592000`)
	}

	// A bound PacketConn's actual port takes precedence over Addr.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	srv.PacketConn = pc
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	want := `h3=":` + port + `"; ma=2592000`
	if v := srv.altSvc(); v != want {
		t.Fatalf("altSvc() with bound PacketConn = %q, want %q", v, want)
	}
}

func decodeHeaderBlockForTest(t *testing.T, block []byte) []string {
	t.Helper()
	headers, err := decodeHeaderBlock(block)
	if err != nil {
		t.Fatal(err)
	}
	return headers
}

// ---------------------------------------------------------------------------
// End-to-end HTTP/1 over TLS
// ---------------------------------------------------------------------------

func TestServerH1HandlerReceivesFingerprint(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	defer srv.Close()

	type result struct {
		method    string
		path      string
		host      string
		userAgent string
		tls       *fingerprint.TLSDetails
		http1     *fingerprint.Http1Details
		req       *Request
	}
	got := make(chan result, 1)
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		res := result{
			method:    r.Method,
			path:      r.URL.Path,
			host:      r.Host,
			userAgent: r.UserAgent(),
			req:       r,
		}
		if r.Fingerprint != nil {
			res.tls = r.Fingerprint.TLS
			res.http1 = r.Fingerprint.Http1
		}
		got <- res
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	})

	if err := srv.Shake(); err != nil {
		t.Fatal(err)
	}

	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("GET /hello?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-agent\r\n\r\n")); err != nil {
		t.Fatal(err)
	}

	select {
	case res := <-got:
		if res.method != "GET" || res.path != "/hello" || res.host != "example.com" || res.userAgent != "test-agent" {
			t.Fatalf("unexpected request: %+v", res)
		}
		if res.tls == nil || res.tls.JA3 == "" || res.tls.JA3Hash == "" {
			t.Fatal("expected TLS fingerprint (JA3) to be populated")
		}
		if res.tls.JA4 == "" || res.tls.PeetPrint == "" {
			t.Fatal("expected JA4 and PeetPrint to be populated")
		}
		if res.http1 == nil || res.http1.HeaderOrderFingerprint == "" {
			t.Fatal("expected HTTP/1 header order fingerprint")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler was not invoked")
	}

	// The response must be readable and carry the body.
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp := string(buf[:n])
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") {
		t.Fatalf("unexpected response head: %q", resp[:min(40, n)])
	}
	if !strings.Contains(resp, "ok") {
		t.Fatal("expected response body")
	}
}

// ---------------------------------------------------------------------------
// WebSocket upgrade
// ---------------------------------------------------------------------------

func TestServerWebSocketUpgrade(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	defer srv.Close()

	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		c, err := w.UpgradeWebSocket(nil)
		if err != nil {
			t.Errorf("UpgradeWebSocket: %v", err)
			return
		}
		defer c.Close(1000, "")
		_, msg, err := c.Read(r.Context())
		if err != nil {
			t.Errorf("ws read: %v", err)
			return
		}
		_ = c.Write(r.Context(), 1, append([]byte("echo: "), msg...))
	})

	if err := srv.Shake(); err != nil {
		t.Fatal(err)
	}

	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	key := "dGhlIHNhbXBsZSBub25jZQ=="
	req := "GET /ws HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q", status)
	}
	headers := map[string]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			headers[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}

	// RFC 6455: Sec-WebSocket-Accept = base64(SHA1(key + GUID))
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])
	if got := headers["sec-websocket-accept"]; got != wantAccept {
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q", got, wantAccept)
	}

	// Send a masked text frame ("ping") and read the echoed frame. Client
	// frames must be masked per RFC 6455.
	mask := []byte{0x37, 0xfa, 0x21, 0x3d}
	payload := []byte("ping")
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i%len(mask)]
	}
	frame := append([]byte{0x81, 0x80 | byte(len(payload))}, mask...)
	frame = append(frame, masked...)
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf[:n], []byte("echo: ping")) {
		t.Fatalf("unexpected ws frame: %q", buf[:n])
	}
}

// ---------------------------------------------------------------------------
// netmux integration
// ---------------------------------------------------------------------------

func TestServerMatchTCP(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	defer srv.Close()

	custom := srv.MatchTCP(netmux.ConnPrefixMatcher("HELO"))

	got := make(chan string, 1)
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		_, _ = w.Write([]byte("https"))
	})

	if err := srv.Shake(); err != nil {
		t.Fatal(err)
	}

	// A custom protocol connection (raw TCP, no TLS).
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	go func() {
		accepted, err := custom.Accept()
		if err != nil {
			got <- "accept error: " + err.Error()
			return
		}
		defer accepted.Close()
		// The netmux replay buffer returns the sniffed prefix on the first
		// read; keep reading until the full payload arrives.
		var buf bytes.Buffer
		tmp := make([]byte, 64)
		_ = accepted.SetReadDeadline(time.Now().Add(2 * time.Second))
		for !strings.Contains(buf.String(), "custom protocol") {
			n, err := accepted.Read(tmp)
			if err != nil {
				got <- "read error: " + err.Error()
				return
			}
			buf.Write(tmp[:n])
		}
		got <- buf.String()
	}()

	if _, err := conn.Write([]byte("HELO custom protocol")); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-got:
		if msg != "HELO custom protocol" {
			t.Fatalf("custom listener got %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("custom protocol connection was not delivered")
	}

	// HTTPS traffic must still reach the Handler.
	tconn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tconn.Close()
	if _, err := tconn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	_ = tconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := tconn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buf[:n]), "https") {
		t.Fatalf("expected handler response on the TLS catch-all, got %q", buf[:n])
	}
}

func TestServerShutdown(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		_, _ = w.Write([]byte("ok"))
	})

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	// Wait until the server has bound its listener, then until it accepts.
	deadline := time.Now().Add(5 * time.Second)
	var addr string
	for addr == "" {
		srv.mu.Lock()
		if srv.Listener != nil {
			addr = srv.Listener.Addr().String()
		}
		srv.mu.Unlock()
		if addr == "" {
			if time.Now().After(deadline) {
				t.Fatal("server did not bind its listener")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return after Shutdown")
	}
}

func TestServerMatchUDP(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.QUIC = &quic.Config{}
	defer srv.Close()

	got := make(chan string, 1)
	// The prefix must not collide with the built-in QUIC matcher (first byte
	// without the 0x40 long-header bit): '1' = 0x31.
	custom := srv.MatchUDP(netmux.PacketPrefix([]byte("1CUS")))

	if err := srv.Shake(); err != nil {
		t.Fatal(err)
	}

	go func() {
		buf := make([]byte, 64)
		n, addr, err := custom.ReadFrom(buf)
		if err != nil {
			got <- "read error: " + err.Error()
			return
		}
		if _, err := custom.WriteTo([]byte("reply"), addr); err != nil {
			got <- "write error: " + err.Error()
			return
		}
		got <- string(buf[:n])
	}()

	client, err := net.Dial("udp", srv.PacketConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("1CUS packet")); err != nil {
		t.Fatal(err)
	}

	select {
	case msg := <-got:
		if msg != "1CUS packet" {
			t.Fatalf("custom packet conn got %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("custom packet was not delivered")
	}

	buf := make([]byte, 64)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "reply" {
		t.Fatalf("reply = %q", buf[:n])
	}
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

// serveSessionRequest runs a single request through h, optionally replaying a
// previously issued session cookie, and returns the recorder plus the
// Set-Cookie header value of the response.
func serveSessionRequest(t *testing.T, h Handler, path, cookie string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.Header.Add("Cookie", cookie)
	}
	w := httptest.NewRecorder()
	ToHTTPHandler(h).ServeHTTP(w, req)
	return w, w.Header().Get("Set-Cookie")
}

func TestServerSessionsRoundTrip(t *testing.T) {
	store := session.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))

	// replacer re-anchors the request context mid-stack, which must not
	// detach the session registry created by the Sessions middleware.
	replacer := func(next Handler) Handler {
		return HandlerFunc(func(w ResponseWriter, r *Request) {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{"replaced"}, true))
			next.ServeHTTP(w, r)
		})
	}

	r := NewRouter()
	r.Use(Sessions)
	r.Use(replacer)

	r.Get("/set", func(w ResponseWriter, r *Request) {
		s, err := GetSession(r, store, "test")
		if err != nil {
			t.Fatalf("get session: %v", err)
		}
		s.Values["visits"] = 1
		if err := SaveSession(r, w); err != nil {
			t.Fatalf("save session: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})
	r.Get("/get", func(w ResponseWriter, r *Request) {
		s, err := GetSession(r, store, "test")
		if err != nil {
			t.Fatalf("get session: %v", err)
		}
		if v, ok := s.Values["visits"].(int); ok {
			w.Write([]byte(strconv.Itoa(v)))
			return
		}
		w.Write([]byte("missing"))
	})

	// First request: create the session and persist a value.
	_, setCookie := serveSessionRequest(t, r, "/set", "")
	if setCookie == "" {
		t.Fatal("expected Set-Cookie header on the first request")
	}
	// Second request: replay the cookie and read the persisted value.
	w2, _ := serveSessionRequest(t, r, "/get", cookieValue(setCookie))
	if got := w2.Body.String(); got != "1" {
		t.Fatalf("expected restored session value %q, got %q", "1", got)
	}
}

func TestServerSessionsFlash(t *testing.T) {
	store := session.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))

	r := NewRouter()
	r.Use(Sessions)

	r.Get("/add", func(w ResponseWriter, r *Request) {
		s, err := GetSession(r, store, "flash")
		if err != nil {
			t.Fatalf("get session: %v", err)
		}
		s.AddFlash("hello")
		if err := SaveSession(r, w); err != nil {
			t.Fatalf("save session: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})
	r.Get("/read", func(w ResponseWriter, r *Request) {
		s, err := GetSession(r, store, "flash")
		if err != nil {
			t.Fatalf("get session: %v", err)
		}
		flashes := s.Flashes()
		parts := make([]string, len(flashes))
		for i, f := range flashes {
			parts[i], _ = f.(string)
		}
		if err := SaveSession(r, w); err != nil {
			t.Fatalf("save session: %v", err)
		}
		w.Write([]byte(strings.Join(parts, ",")))
	})

	// Add a flash and keep its cookie.
	_, setCookie := serveSessionRequest(t, r, "/add", "")
	if setCookie == "" {
		t.Fatal("expected Set-Cookie header")
	}
	// The flash is delivered once...
	w2, cookie2 := serveSessionRequest(t, r, "/read", cookieValue(setCookie))
	if got := w2.Body.String(); got != "hello" {
		t.Fatalf("expected flash %q, got %q", "hello", got)
	}
	// ...and consumed afterwards (the read response carries the updated
	// session without the flash).
	w3, _ := serveSessionRequest(t, r, "/read", cookieValue(cookie2))
	if got := w3.Body.String(); got != "" {
		t.Fatalf("expected consumed flash, got %q", got)
	}
}

// cookieValue extracts "name=value" from a Set-Cookie header value.
func cookieValue(setCookie string) string {
	return strings.SplitN(setCookie, ";", 2)[0]
}
