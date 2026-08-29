package server

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/server/autocert"
	"github.com/malivvan/server/autocert/acmetest"
	"github.com/malivvan/tls"
)

// TestServerACME issues a real certificate for the SNI host through the
// built-in TLS listener using Server.ACME and the tls-alpn-01 challenge.
func TestServerACME(t *testing.T) {
	const domain = "example.org"

	// ACME test CA that validates tls-alpn-01 challenges by dialing the
	// server's TLS listener.
	ca := acmetest.NewCAServer(t).Start()

	storeDir := t.TempDir()
	store, err := autocert.NewFileStore(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	m := &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Store:  store,
		Client: &autocert.Client{DirectoryURL: ca.URL()},
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ln.Addr().String())
	srv.Listener = ln
	srv.ACME = m
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		w.Write([]byte("OK"))
	})
	done := make(chan error, 1)
	go func() { done <- srv.ServeTCP(ln) }()
	t.Cleanup(func() { srv.Close() })

	// Tell the CA where to dial to validate the challenge.
	ca.Resolve(domain, ln.Addr().String())

	// A client visiting the server over TLS.
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    ca.Roots(),
			ServerName: domain,
		},
	}
	client := &http.Client{Transport: tr}
	var res *http.Response
	deadline := time.Now().Add(30 * time.Second)
	for {
		res, err = client.Get("https://" + ln.Addr().String() + "/")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("client.Get: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if v := string(b); v != "OK" {
		t.Errorf("response: %q; want 'OK'", v)
	}

	// The issued certificate must be persisted in the FileStore.
	if _, err := os.Stat(filepath.Join(storeDir, domain+".crt")); err != nil {
		t.Errorf("%s.crt: %v", domain, err)
	}
	if _, err := os.Stat(filepath.Join(storeDir, domain+".key")); err != nil {
		t.Errorf("%s.key: %v", domain, err)
	}
	crt, key, err := store.Get(domain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(crt, "BEGIN CERTIFICATE") || !strings.Contains(key, "PRIVATE KEY") {
		t.Error("stored certificate/key are not PEM-encoded")
	}

	// A second client handshake must be served from the store: swap in a
	// manager whose CA is unreachable, so any ACME attempt would fail.
	m2 := &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Store:  store,
		Client: &autocert.Client{DirectoryURL: "http://127.0.0.1:1/"},
	}
	srv.ACME = m2
	req, err := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("second handshake: %v", err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Errorf("second response status: %d; want 200", res2.StatusCode)
	}
}
