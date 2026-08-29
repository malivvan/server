package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/http/httptest"
	"github.com/malivvan/tls"
)

// geoipTestDir copies the geoip package test databases into a temp dir
// under their download file names and returns the dir.
func geoipTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, edition := range []string{"GeoLite2-Country", "GeoLite2-City", "GeoLite2-ASN"} {
		data, err := os.ReadFile(filepath.Join("geoip", "testdata", edition+"-Test.mmdb"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, edition+".mmdb"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGeoIPDefaults(t *testing.T) {
	srv := NewServer(":0")
	srv.GeoIP = &GeoIPConfig{}
	srv.startGeoIP()

	if srv.geoipCfg == nil {
		t.Fatal("geoipCfg not initialized")
	}
	if srv.geoipCfg.path != "./geoip" {
		t.Errorf("default Path = %q; want ./geoip", srv.geoipCfg.path)
	}
	if srv.geoipCfg.interval != 24*time.Hour {
		t.Errorf("default Interval = %v; want 24h", srv.geoipCfg.interval)
	}
	if srv.geoipCfg.license != "" || srv.geoipCfg.country || srv.geoipCfg.city || srv.geoipCfg.asn {
		t.Errorf("defaults not zero: %+v", srv.geoipCfg)
	}
	srv.Close()
}

func TestGeoIPLookup(t *testing.T) {
	srv := NewServer(":0")
	srv.GeoIP = &GeoIPConfig{
		Path:    geoipTestDir(t),
		Country: true,
		City:    true,
		ASN:     true,
	}
	srv.startGeoIP()

	// London IP from the test databases.
	req := &Request{}
	srv.attachGeoIP(req, "81.2.69.160:1234")
	if req.Country == nil {
		t.Fatal("Country is nil")
	}
	if got := req.Country.Country.ISOCode; got != "GB" {
		t.Errorf("Country.ISOCode = %q; want GB", got)
	}
	if req.City == nil {
		t.Fatal("City is nil")
	}
	if got := req.City.City.Names.English; got != "London" {
		t.Errorf("City.Names.English = %q; want London", got)
	}

	// ASN test IP.
	req2 := &Request{}
	srv.attachGeoIP(req2, "1.128.0.0")
	if req2.ASN == nil {
		t.Fatal("ASN is nil")
	}
	if got := req2.ASN.AutonomousSystemNumber; got != 1221 {
		t.Errorf("ASN number = %d; want 1221", got)
	}

	// Unparseable remote address leaves fields nil.
	req3 := &Request{}
	srv.attachGeoIP(req3, "not-an-address")
	if req3.Country != nil || req3.City != nil || req3.ASN != nil {
		t.Error("fields populated for unparseable address")
	}

	srv.Close()
}

func TestGeoIPDisabled(t *testing.T) {
	srv := NewServer(":0")
	req := &Request{}
	srv.attachGeoIP(req, "81.2.69.160:1234")
	if req.Country != nil || req.City != nil || req.ASN != nil {
		t.Error("GeoIP fields populated while GeoIP is disabled")
	}
	srv.Close()
}

func TestGeoIPMissingFileNoLicense(t *testing.T) {
	srv := NewServer(":0")
	srv.GeoIP = &GeoIPConfig{
		Path:    t.TempDir(), // empty
		Country: true,
	}
	srv.startGeoIP()
	if srv.geoipReader.country != nil {
		t.Error("reader opened despite missing file and no license")
	}
	req := &Request{}
	srv.attachGeoIP(req, "81.2.69.160:1234")
	if req.Country != nil {
		t.Error("Country populated without a reader")
	}
	srv.Close()
}

// tarGz wraps the given file under a MaxMind-style directory entry and
// returns the gzipped tar archive bytes.
func tarGz(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0600,
		Size: int64(len(data)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGeoIPDownload(t *testing.T) {
	cityData, err := os.ReadFile(filepath.Join("geoip", "testdata", "GeoLite2-City-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	archive := tarGz(t, "GeoLite2-City_20250101/GeoLite2-City.mmdb", cityData)

	var downloads atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		if got := r.URL.Query().Get("edition_id"); got != "GeoLite2-City" {
			t.Errorf("edition_id = %q; want GeoLite2-City", got)
		}
		if got := r.URL.Query().Get("license_key"); got != "test-license" {
			t.Errorf("license_key = %q; want test-license", got)
		}
		if got := r.URL.Query().Get("suffix"); got != "tar.gz" {
			t.Errorf("suffix = %q; want tar.gz", got)
		}
		w.Write(archive)
	}))
	defer ts.Close()

	old := maxmindDownloadURL
	maxmindDownloadURL = ts.URL
	defer func() { maxmindDownloadURL = old }()

	dir := t.TempDir()
	srv := NewServer(":0")
	srv.GeoIP = &GeoIPConfig{
		Path:    dir,
		License: "test-license",
		City:    true,
	}
	srv.startGeoIP()
	defer srv.Close()

	if got := downloads.Load(); got != 1 {
		t.Errorf("downloads = %d; want 1", got)
	}

	// The extracted database must be usable.
	req := &Request{}
	srv.attachGeoIP(req, "81.2.69.160:1234")
	if req.City == nil || req.City.City.Names.English != "London" {
		t.Errorf("City = %+v; want London record", req.City)
	}
	if _, err := os.Stat(filepath.Join(dir, "GeoLite2-City.mmdb")); err != nil {
		t.Errorf("downloaded database file: %v", err)
	}
}

// TestGeoIPRequestEndToEnd runs a real server with GeoIP enabled and
// verifies the Request fields are populated for requests from the loopback
// address (which has no entry in the test databases, so the records are
// non-nil but empty).
func TestGeoIPRequestEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ln.Addr().String())
	srv.Listener = ln
	srv.GeoIP = &GeoIPConfig{
		Path:    geoipTestDir(t),
		Country: true,
		City:    true,
		ASN:     true,
	}
	var got Request
	srv.Handler = HandlerFunc(func(w ResponseWriter, r *Request) {
		got = *r
		w.Write([]byte("OK"))
	})
	done := make(chan error, 1)
	go func() { done <- srv.ServeTCP(ln) }()
	t.Cleanup(func() { srv.Close() })

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	req, err := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	if got.Country == nil || got.City == nil || got.ASN == nil {
		t.Fatalf("GeoIP fields not populated: country=%v city=%v asn=%v", got.Country, got.City, got.ASN)
	}
	if got.Country.HasData() || got.City.HasData() || got.ASN.HasData() {
		t.Error("loopback address unexpectedly has GeoIP data")
	}
}

func TestGeoIPRefresh(t *testing.T) {
	countryData, err := os.ReadFile(filepath.Join("geoip", "testdata", "GeoLite2-Country-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	archive := tarGz(t, "GeoLite2-Country_20250101/GeoLite2-Country.mmdb", countryData)

	var downloads atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		w.Write(archive)
	}))
	defer ts.Close()

	old := maxmindDownloadURL
	maxmindDownloadURL = ts.URL
	defer func() { maxmindDownloadURL = old }()

	srv := NewServer(":0")
	srv.GeoIP = &GeoIPConfig{
		Path:     t.TempDir(),
		License:  "test-license",
		Interval: 20 * time.Millisecond,
		Country:  true,
	}
	srv.startGeoIP()
	defer srv.Close()

	// The refresh loop should re-download well before a second passes.
	deadline := time.Now().Add(2 * time.Second)
	for downloads.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := downloads.Load(); got < 3 {
		t.Errorf("downloads = %d; want >= 3 (initial + refreshes)", got)
	}

	// Shut down and wait for the refresh loop to stop (and its in-flight
	// download to be canceled) before the temp directory is cleaned up.
	srv.Close()
	base := downloads.Load()
	deadline = time.Now().Add(2 * time.Second)
	for downloads.Load() != base && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}
