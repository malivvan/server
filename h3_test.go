package server

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/quic"
	"github.com/malivvan/quic/http3"
	"github.com/malivvan/quic/webtransport"
	"github.com/malivvan/tls"
)

// startH3TestServer starts a Server with QUIC enabled whose handler answers
// every request with "h3 <path>" and returns the server plus its UDP address
// (the address announced via the Alt-Svc header).
func startH3TestServer(t *testing.T) (*Server, string) {
	t.Helper()
	srv := NewServer("127.0.0.1:0")
	srv.QUIC = &quic.Config{}
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("h3 " + r.URL.Path))
	})
	if err := srv.Shake(); err != nil {
		t.Fatal(err)
	}
	return srv, srv.PacketConn.LocalAddr().String()
}

// h3Get issues a single HTTP/3 GET through tr and returns the response body.
func h3Get(t *testing.T, tr *http3.Transport, addr, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(body)
}

// TestServerH3PlainRequest is a regression test for the hang observed with
// Firefox and Chrome: after the Alt-Svc header advertises HTTP/3 on the h2
// response, browsers open a plain QUIC connection that does NOT negotiate the
// WebTransport transport parameters (QUIC datagrams, stream resets with
// partial delivery). The server previously rejected those connections right
// after the QUIC handshake without responding, leaving the browser hanging
// indefinitely. Plain HTTP/3 requests must be served regardless.
func TestServerH3PlainRequest(t *testing.T) {
	srv, addr := startH3TestServer(t)
	defer srv.Close()

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.Close()

	if got := h3Get(t, tr, addr, "/plain"); got != "h3 /plain" {
		t.Fatalf("body = %q, want %q", got, "h3 /plain")
	}
}

// TestServerH3RequestDatagramsOnly covers clients that advertise QUIC
// datagrams (e.g. for WebTransport) but not stream resets with partial
// delivery: their ordinary HTTP/3 requests must also be served.
func TestServerH3RequestDatagramsOnly(t *testing.T) {
	srv, addr := startH3TestServer(t)
	defer srv.Close()

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	defer tr.Close()

	if got := h3Get(t, tr, addr, "/dgram"); got != "h3 /dgram" {
		t.Fatalf("body = %q, want %q", got, "h3 /dgram")
	}
}

// TestServerH3RequestWebTransportCapable covers fully WebTransport-capable
// clients (both transport parameters negotiated): the request must go through
// the full webtransport.Server stack.
func TestServerH3RequestWebTransportCapable(t *testing.T) {
	srv, addr := startH3TestServer(t)
	defer srv.Close()

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		EnableDatagrams: true,
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	defer tr.Close()

	if got := h3Get(t, tr, addr, "/wt"); got != "h3 /wt" {
		t.Fatalf("body = %q, want %q", got, "h3 /wt")
	}
}

// TestServerWebTransportSession verifies that a real WebTransport session
// (CONNECT + bidirectional stream echo) still works end to end.
func TestServerWebTransportSession(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.QUIC = &quic.Config{}
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		sess, err := w.UpgradeWebTransport()
		if err != nil {
			t.Errorf("UpgradeWebTransport: %v", err)
			return
		}
		defer sess.CloseWithError(0, "")
		str, err := sess.AcceptStream(r.Context())
		if err != nil {
			t.Errorf("AcceptStream: %v", err)
			return
		}
		msg, err := io.ReadAll(str)
		if err != nil {
			t.Errorf("read stream: %v", err)
			return
		}
		_, _ = str.Write(append([]byte("echo: "), msg...))
		_ = str.Close()
	})
	if err := srv.Shake(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tr := &webtransport.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	addr := srv.PacketConn.LocalAddr().String()
	rsp, sess, err := tr.Dial(ctx, "https://"+addr+"/wt", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer sess.CloseWithError(0, "")
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", rsp.StatusCode)
	}

	str, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = str.Close()
	got, err := io.ReadAll(str)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "echo: ping" {
		t.Fatalf("echo = %q, want %q", got, "echo: ping")
	}
}

// TestServerH3OverServeUDP exercises the ServeUDP path (which registers the
// QUIC matcher before user matchers and an AnyPacket catch-all) with a plain
// HTTP/3 request.
func TestServerH3OverServeUDP(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.QUIC = &quic.Config{}
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		_, _ = w.Write([]byte("udp " + r.URL.Path))
	})

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeUDP(pc)
	}()
	defer func() {
		srv.Close()
		<-done
	}()

	// Wait until the mux is serving before dialing.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addr := pc.LocalAddr().String()

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.Close()

	for {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "udp /x" {
				t.Fatalf("body = %q, want %q", body, "udp /x")
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("request did not succeed: %v", err)
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}
}
