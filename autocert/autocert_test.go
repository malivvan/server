// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package autocert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/http/httptest"
	"github.com/malivvan/server/autocert/acmetest"
	"github.com/malivvan/tls"
)

const exampleDomain = "example.org"

type memStore struct {
	t  *testing.T
	mu sync.Mutex
	m  map[string][2]string
}

func (s *memStore) Get(sni string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[sni]
	if !ok {
		return "", "", ErrCacheMiss
	}
	return v[0], v[1], nil
}

func (s *memStore) Set(sni, crt, key string) error {
	if !filenameSafe(sni) {
		s.t.Errorf("invalid characters in store key %q", sni)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[sni] = [2]string{crt, key}
	return nil
}

// filenameSafe returns whether all characters in s are printable ASCII
// and safe to use in a filename on most filesystems.
func filenameSafe(s string) bool {
	for _, c := range s {
		if c < 0x20 || c > 0x7E {
			return false
		}
		switch c {
		case '\\', '/', ':', '*', '?', '"', '<', '>', '|':
			return false
		}
	}
	return true
}

func newMemStore(t *testing.T) *memStore {
	return &memStore{
		t: t,
		m: make(map[string][2]string),
	}
}

func (s *memStore) numCerts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func clientHelloInfo(sni string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:   sni,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305},
	}
}

func testManager(t *testing.T) *Manager {
	man := &Manager{
		Prompt: AcceptTOS,
		Store:  newMemStore(t),
	}
	t.Cleanup(man.stopRenew)
	return man
}

func TestGetCertificate(t *testing.T) {
	tests := []struct {
		name        string
		hello       *tls.ClientHelloInfo
		domain      string
		expectError string
		prepare     func(t *testing.T, man *Manager, s *acmetest.CAServer)
		verify      func(t *testing.T, man *Manager, leaf *x509.Certificate)
	}{
		{
			name:   "ALPN",
			hello:  clientHelloInfo("example.org"),
			domain: "example.org",
		},
		{
			name:   "nilPrompt",
			hello:  clientHelloInfo("example.org"),
			domain: "example.org",
			prepare: func(t *testing.T, man *Manager, s *acmetest.CAServer) {
				man.Prompt = nil
			},
			expectError: "missing Manager.Prompt",
		},
		{
			name:   "trailingDot",
			hello:  clientHelloInfo("example.org."),
			domain: "example.org",
		},
		{
			name:   "unicodeIDN",
			hello:  clientHelloInfo("éé.com"),
			domain: "xn--9caa.com",
		},
		{
			name:   "unicodeIDN/mixedCase",
			hello:  clientHelloInfo("éÉ.com"),
			domain: "xn--9caa.com",
		},
		{
			name:   "upperCase",
			hello:  clientHelloInfo("EXAMPLE.ORG"),
			domain: "example.org",
		},
		{
			name:   "goodCache",
			hello:  clientHelloInfo("example.org"),
			domain: "example.org",
			prepare: func(t *testing.T, man *Manager, s *acmetest.CAServer) {
				// Make a valid cert and store it. No ResolveGetCertificate
				// is configured for this case, so the ACME flow would fail:
				// the stored cert must be used.
				c := s.Start().LeafCert(exampleDomain, "ECDSA",
					time.Date(2022, time.January, 1, 0, 0, 0, 0, time.UTC),
					time.Date(2122, time.January, 1, 0, 0, 0, 0, time.UTC),
				)
				if err := man.storeCert(exampleDomain, c); err != nil {
					t.Fatalf("man.storeCert: %v", err)
				}
			},
		},
		{
			name:   "expiredCache",
			hello:  clientHelloInfo("example.org"),
			domain: "example.org",
			prepare: func(t *testing.T, man *Manager, s *acmetest.CAServer) {
				// Make an expired cert and store it.
				c := s.Start().LeafCert(exampleDomain, "ECDSA", time.Now().Add(-10*time.Minute), time.Now().Add(-5*time.Minute))
				if err := man.storeCert(exampleDomain, c); err != nil {
					t.Fatalf("man.storeCert: %v", err)
				}
			},
		},
		{
			name:   "almostExpiredCache",
			hello:  clientHelloInfo("example.org"),
			domain: "example.org",
			prepare: func(t *testing.T, man *Manager, s *acmetest.CAServer) {
				man.RenewBefore = 24 * time.Hour
				// Store an almost expired cert.
				c := s.Start().LeafCert(exampleDomain, "ECDSA", time.Now(), time.Now().Add(10*time.Minute))
				if err := man.storeCert(exampleDomain, c); err != nil {
					t.Fatalf("man.storeCert: %v", err)
				}
			},
		},
		{
			name:   "provideExternalAuth",
			hello:  clientHelloInfo("example.org"),
			domain: "example.org",
			prepare: func(t *testing.T, man *Manager, s *acmetest.CAServer) {
				s.ExternalAccountRequired()

				man.ExternalAccountBinding = &ExternalAccountBinding{
					KID: "test-key",
					Key: make([]byte, 32),
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			man := testManager(t)
			s := acmetest.NewCAServer(t)
			if tt.name != "goodCache" {
				s.ResolveGetCertificate(tt.domain, man.GetCertificate)
			}

			if tt.prepare != nil {
				tt.prepare(t, man, s)
			}

			s.Start()

			man.Client = &Client{DirectoryURL: s.URL()}

			tlscert, err := man.GetCertificate(tt.hello)
			if tt.expectError != "" {
				if err == nil {
					t.Fatal("expected error, got certificate")
				}
				if !strings.Contains(err.Error(), tt.expectError) {
					t.Errorf("got %q, expected %q", err, tt.expectError)
				}
				return
			}
			if err != nil {
				t.Fatalf("man.GetCertificate: %v", err)
			}

			leaf, err := x509.ParseCertificate(tlscert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			opts := x509.VerifyOptions{
				DNSName:       tt.domain,
				Intermediates: x509.NewCertPool(),
				Roots:         s.Roots(),
			}
			for _, cert := range tlscert.Certificate[1:] {
				c, err := x509.ParseCertificate(cert)
				if err != nil {
					t.Fatal(err)
				}
				opts.Intermediates.AddCert(c)
			}
			if _, err := leaf.Verify(opts); err != nil {
				t.Error(err)
			}

			if san := leaf.DNSNames[0]; san != tt.domain {
				t.Errorf("got SAN %q, expected %q", san, tt.domain)
			}

			if tt.verify != nil {
				tt.verify(t, man, leaf)
			}
		})
	}
}

func TestGetCertificate_failedAttempt(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer ts.Close()

	d := createCertRetryAfter
	f := testDidRemoveState
	defer func() {
		createCertRetryAfter = d
		testDidRemoveState = f
	}()
	createCertRetryAfter = 0
	done := make(chan struct{})
	testDidRemoveState = func(name string) {
		if name != exampleDomain {
			t.Errorf("testDidRemoveState: name = %v; want %v", name, exampleDomain)
		}
		close(done)
	}
	man := &Manager{
		Prompt: AcceptTOS,
		Client: &Client{DirectoryURL: ts.URL},
	}
	_, err := man.GetCertificate(clientHelloInfo(exampleDomain))
	if err == nil {
		t.Fatal("expected error")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for state removal")
	}
}

func TestGetCertificate_concurrent(t *testing.T) {
	// An unreachable directory URL makes the owner goroutine fail
	// quickly inside createCert, so its writes overlap with the
	// non-owner goroutines reaching the same code path.
	m := &Manager{
		Prompt: AcceptTOS,
		Client: &Client{DirectoryURL: "http://127.0.0.1:1/"},
	}
	defer m.stopRenew()

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			m.GetCertificate(clientHelloInfo(exampleDomain))
		}()
	}
	close(start)
	wg.Wait()
}

func TestHostWhitelist(t *testing.T) {
	policy := HostWhitelist("example.com", "EXAMPLE.ORG", "*.example.net", "éÉ.com")
	tt := []struct {
		host  string
		allow bool
	}{
		{"example.com", true},
		{"example.org", true},
		{"xn--9caa.com", true}, // éé.com
		{"one.example.com", false},
		{"two.example.org", false},
		{"three.example.net", false},
		{"dummy", false},
	}
	for i, test := range tt {
		err := policy(nil, test.host)
		if err != nil && test.allow {
			t.Errorf("%d: policy(%q): %v; want nil", i, test.host, err)
		}
		if err == nil && !test.allow {
			t.Errorf("%d: policy(%q): nil; want an error", i, test.host)
		}
	}
}

func TestFileStore(t *testing.T) {
	dir := t.TempDir()
	fs, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	const sni = "sovv.net"
	const crt = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	const key = "-----BEGIN PRIVATE KEY-----\nMIIA\n-----END PRIVATE KEY-----\n"
	if err := fs.Set(sni, crt, key); err != nil {
		t.Fatal(err)
	}

	// Files must be named "<sni>.crt" and "<sni>.key".
	if _, err := os.Stat(filepath.Join(dir, "sovv.net.crt")); err != nil {
		t.Errorf("sovv.net.crt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sovv.net.key")); err != nil {
		t.Errorf("sovv.net.key: %v", err)
	}

	gotCrt, gotKey, err := fs.Get(sni)
	if err != nil {
		t.Fatal(err)
	}
	if gotCrt != crt || gotKey != key {
		t.Errorf("Get(%q) = (%q, %q); want (%q, %q)", sni, gotCrt, gotKey, crt, key)
	}

	// Overwrite round-trips.
	if err := fs.Set(sni, "new-crt", "new-key"); err != nil {
		t.Fatal(err)
	}
	gotCrt, gotKey, err = fs.Get(sni)
	if err != nil {
		t.Fatal(err)
	}
	if gotCrt != "new-crt" || gotKey != "new-key" {
		t.Errorf("Get after Set = (%q, %q); want (new-crt, new-key)", gotCrt, gotKey)
	}

	// Missing host returns ErrCacheMiss.
	if _, _, err := fs.Get("missing.example"); err != ErrCacheMiss {
		t.Errorf("Get(missing) = %v; want ErrCacheMiss", err)
	}
}

func TestNewFileStoreMkdirAll(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "certs")
	if _, err := NewFileStore(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("directory not created: %v", err)
	}
}

func TestValidCert(t *testing.T) {
	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key3, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cert1, err := dummyCert(key1.Public(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := dummyCert(key2.Public(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	cert3, err := dummyCert(key3.Public(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	early, err := dateDummyCert(key1.Public(), now.Add(time.Hour), now.Add(2*time.Hour), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	expired, err := dateDummyCert(key1.Public(), now.Add(-2*time.Hour), now.Add(-time.Hour), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	wrongHost, err := dateDummyCert(key1.Public(), now, now.Add(2*time.Hour), "wrong.org")
	if err != nil {
		t.Fatal(err)
	}

	tt := []struct {
		name string
		key  crypto.Signer
		cert [][]byte
		ok   bool
	}{
		{"key1", key1, [][]byte{cert1}, true},
		{"key2", key2, [][]byte{cert2}, true},
		{"key3", key3, [][]byte{cert3}, true},
		{"key1/key2", key1, [][]byte{cert1, cert2}, true},
		{"key2/key1", key2, [][]byte{cert2, cert1}, true},
		{"key2/key3", key2, [][]byte{cert2, cert3}, true},
		{"key3/key2", key3, [][]byte{cert3, cert2}, true},
		{"key1/key3", key1, [][]byte{cert1, cert3}, true},
		{"key1/early", key1, [][]byte{early}, false},
		{"key1/expired", key1, [][]byte{expired}, false},
		{"key1/wrongHost", key1, [][]byte{wrongHost}, false},
	}
	for _, tt := range tt {
		_, err := validCert(exampleDomain, tt.cert, tt.key, now)
		if ok := err == nil; ok != tt.ok {
			t.Errorf("%s: err = %v; want ok=%v", tt.name, err, tt.ok)
		}
	}
}

func TestEndToEndALPN(t *testing.T) {
	const domain = "example.org"

	// ACME CA server
	ca := acmetest.NewCAServer(t).Start()

	// User HTTPS server.
	m := &Manager{
		Prompt: AcceptTOS,
		Client: &Client{DirectoryURL: ca.URL()},
	}
	us := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("OK"))
	}))
	us.TLS = &tls.Config{
		NextProtos: []string{"http/1.1", ALPNProto},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := m.GetCertificate(hello)
			if err != nil {
				t.Errorf("m.GetCertificate: %v", err)
			}
			return cert, err
		},
	}
	us.StartTLS()
	defer us.Close()
	// In TLS-ALPN challenge verification, CA connects to the domain:443 in question.
	// Because the domain won't resolve in tests, we need to tell the CA
	// where to dial to instead.
	ca.Resolve(domain, strings.TrimPrefix(us.URL, "https://"))

	// A client visiting user's HTTPS server.
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    ca.Roots(),
			ServerName: domain,
		},
	}
	client := &http.Client{Transport: tr}
	res, err := client.Get(us.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if v := string(b); v != "OK" {
		t.Errorf("user server response: %q; want 'OK'", v)
	}
}

func dummyCert(pub interface{}, san ...string) ([]byte, error) {
	return dateDummyCert(pub, time.Now(), time.Now().Add(90*24*time.Hour), san...)
}

func dateDummyCert(pub interface{}, start, end time.Time, san ...string) ([]byte, error) {
	// use ECDSA to harmlessly test having a non-RSA leaf in the chain
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Test Acme Co"}},
		NotBefore:             start,
		NotAfter:              end,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range san {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
}
