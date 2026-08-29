package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/server/geoip"
	"github.com/malivvan/zero/log"
)

const (
	// defaultGeoIPPath is the default GeoIPConfig.Path.
	defaultGeoIPPath = "./geoip"
	// defaultGeoIPInterval is the default GeoIPConfig.Interval (1 day).
	defaultGeoIPInterval = 24 * time.Hour
)

// GeoIPConfig configures the automatic retrieval and lookup of the MaxMind
// GeoLite2 Country, City and ASN databases.
//
// The databases are downloaded as tar.gz archives from MaxMind's download
// endpoint using License, stored in Path and refreshed every Interval.
// When License is empty, the server only uses database files already
// present in Path and never downloads. Lookups are enabled per database
// type via the Country, City and ASN flags, which also control which of
// the corresponding Request fields get populated.
type GeoIPConfig struct {
	// Path is the directory holding (and receiving) the .mmdb database
	// files. Defaults to "./geoip".
	Path string
	// License is the MaxMind license key used for downloads. Empty
	// disables downloads.
	License string
	// Interval is how often the databases are re-downloaded and reloaded.
	// Defaults to 24 hours.
	Interval time.Duration
	// Country enables the GeoLite2-Country database and populates
	// Request.Country.
	Country bool
	// City enables the GeoLite2-City database and populates Request.City.
	City bool
	// ASN enables the GeoLite2-ASN database and populates Request.ASN.
	ASN bool
}

// geoIPConfig is the normalized, immutable copy of GeoIPConfig used by the
// server runtime.
type geoIPConfig struct {
	path     string
	license  string
	interval time.Duration
	country  bool
	city     bool
	asn      bool
}

// geoIPReaders holds the currently active database readers, guarded by
// Server.geoipMu.
type geoIPReaders struct {
	country *geoip.Reader
	city    *geoip.Reader
	asn     *geoip.Reader
}

// maxmindDownloadURL is the MaxMind GeoIP download endpoint. It is a
// variable so tests can point it at a local server.
var maxmindDownloadURL = "https://download.maxmind.com/app/geoip_download"

// startGeoIP initializes the GeoIP subsystem: it applies defaults, loads the
// enabled databases (downloading missing ones when a license key is set) and
// starts the periodic refresh loop. It is a no-op when Server.GeoIP is nil
// and runs at most once per Server.
func (srv *Server) startGeoIP() {
	if srv.GeoIP == nil {
		return
	}
	srv.geoipOnce.Do(func() {
		cfg := &geoIPConfig{
			path:     srv.GeoIP.Path,
			license:  srv.GeoIP.License,
			interval: srv.GeoIP.Interval,
			country:  srv.GeoIP.Country,
			city:     srv.GeoIP.City,
			asn:      srv.GeoIP.ASN,
		}
		if cfg.path == "" {
			cfg.path = defaultGeoIPPath
		}
		if cfg.interval <= 0 {
			cfg.interval = defaultGeoIPInterval
		}
		srv.geoipCfg = cfg
		if err := srv.loadGeoIP(context.Background(), false); err != nil {
			log.Error().Err(err).Msg("geoip: initial database load failed")
		}
		srv.geoipWG.Add(1)
		go func() {
			defer srv.geoipWG.Done()
			srv.geoipRefreshLoop()
		}()
	})
}

// geoipRefreshLoop re-downloads and reloads the databases every Interval
// until the server shuts down. Downloads only happen when a license key is
// configured, and are canceled when the server shuts down.
func (srv *Server) geoipRefreshLoop() {
	ticker := time.NewTicker(srv.geoipCfg.interval)
	defer ticker.Stop()
	for {
		select {
		case <-srv.done:
			return
		case <-ticker.C:
			if srv.geoipCfg.license == "" {
				continue
			}
			// Cancel the download when the server shuts down mid-refresh.
			ctx, cancel := context.WithCancel(srv.ctx)
			err := srv.loadGeoIP(ctx, true)
			cancel()
			if err != nil {
				log.Error().Err(err).Msg("geoip: database refresh failed")
			}
		}
	}
}

// loadGeoIP ensures every enabled database is present in Path (downloading
// it when a license key is configured and the file is missing, or whenever
// force is set) and opens it, atomically swapping the active readers.
// Retired readers are kept open until Server.Shutdown so in-flight lookups
// never race with an unmap.
func (srv *Server) loadGeoIP(ctx context.Context, force bool) error {
	if err := os.MkdirAll(srv.geoipCfg.path, 0700); err != nil {
		return fmt.Errorf("geoip: create database directory: %w", err)
	}

	var (
		readers geoIPReaders
		errs    []error
	)
	if srv.geoipCfg.country {
		r, err := srv.openGeoIP(ctx, "GeoLite2-Country", force)
		if err != nil {
			errs = append(errs, err)
		} else {
			readers.country = r
		}
	}
	if srv.geoipCfg.city {
		r, err := srv.openGeoIP(ctx, "GeoLite2-City", force)
		if err != nil {
			errs = append(errs, err)
		} else {
			readers.city = r
		}
	}
	if srv.geoipCfg.asn {
		r, err := srv.openGeoIP(ctx, "GeoLite2-ASN", force)
		if err != nil {
			errs = append(errs, err)
		} else {
			readers.asn = r
		}
	}

	srv.geoipMu.Lock()
	if old := srv.geoipReader; old.country != nil || old.city != nil || old.asn != nil {
		srv.geoipClosed = append(srv.geoipClosed, geoIPReaderSlice(old)...)
	}
	srv.geoipReader = readers
	srv.geoipMu.Unlock()

	if len(errs) > 0 {
		return fmt.Errorf("geoip: %d of %d databases failed to load: %v", len(errs), srv.geoIPEnabledCount(), errs[0])
	}
	return nil
}

// geoIPEnabledCount returns the number of enabled database types.
func (srv *Server) geoIPEnabledCount() int {
	n := 0
	if srv.geoipCfg.country {
		n++
	}
	if srv.geoipCfg.city {
		n++
	}
	if srv.geoipCfg.asn {
		n++
	}
	return n
}

func geoIPReaderSlice(r geoIPReaders) []*geoip.Reader {
	var out []*geoip.Reader
	if r.country != nil {
		out = append(out, r.country)
	}
	if r.city != nil {
		out = append(out, r.city)
	}
	if r.asn != nil {
		out = append(out, r.asn)
	}
	return out
}

// openGeoIP returns a reader for the given GeoLite2 edition, downloading the
// database file first when it is missing or force is set (downloads require
// a configured license key).
func (srv *Server) openGeoIP(ctx context.Context, edition string, force bool) (*geoip.Reader, error) {
	file := filepath.Join(srv.geoipCfg.path, edition+".mmdb")
	if _, err := os.Stat(file); err != nil {
		if srv.geoipCfg.license == "" {
			return nil, fmt.Errorf("geoip: %s: database file %s not found (no license key configured for download)", edition, file)
		}
		if err := srv.downloadGeoIP(ctx, file, edition); err != nil {
			return nil, fmt.Errorf("geoip: download %s: %w", edition, err)
		}
	} else if force {
		if srv.geoipCfg.license == "" {
			return nil, fmt.Errorf("geoip: %s: refresh requires a license key", edition)
		}
		if err := srv.downloadGeoIP(ctx, file, edition); err != nil {
			return nil, fmt.Errorf("geoip: download %s: %w", edition, err)
		}
	}
	r, err := geoip.Open(file)
	if err != nil {
		return nil, fmt.Errorf("geoip: open %s: %w", file, err)
	}
	return r, nil
}

// downloadGeoIP downloads the tar.gz archive for edition from MaxMind and
// writes the extracted .mmdb file to file.
func (srv *Server) downloadGeoIP(ctx context.Context, file, edition string) error {
	url := maxmindDownloadURL + "?edition_id=" + edition + "&suffix=tar.gz&license_key=" + srv.geoipCfg.license
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	data, err := extractMMDB(resp.Body, edition)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		return err
	}
	return nil
}

// extractMMDB reads a MaxMind tar.gz archive and returns the bytes of the
// file named "<edition>.mmdb" inside it.
func extractMMDB(r io.Reader, edition string) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()

	want := edition + ".mmdb"
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if path.Base(hdr.Name) != want {
			continue
		}
		// Cap the extracted database at 1 GiB.
		data, err := io.ReadAll(io.LimitReader(tr, 1<<30))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", hdr.Name, err)
		}
		return data, nil
	}
	return nil, fmt.Errorf("no %s file found in archive", want)
}

// attachGeoIP populates the Country, City and ASN fields of r from the
// GeoIP databases for the given remote address ("ip:port"). It is a no-op
// when GeoIP is disabled, the address cannot be parsed, or a lookup fails.
func (srv *Server) attachGeoIP(r *Request, remoteAddr string) {
	if srv.geoipCfg == nil {
		return
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return
	}

	srv.geoipMu.RLock()
	readers := srv.geoipReader
	srv.geoipMu.RUnlock()

	if srv.geoipCfg.country && readers.country != nil {
		if c, err := readers.country.Country(addr); err == nil {
			r.Country = c
		}
	}
	if srv.geoipCfg.city && readers.city != nil {
		if c, err := readers.city.City(addr); err == nil {
			r.City = c
		}
	}
	if srv.geoipCfg.asn && readers.asn != nil {
		if a, err := readers.asn.ASN(addr); err == nil {
			r.ASN = a
		}
	}
}

// closeGeoIP stops the refresh loop and closes the active and retired GeoIP
// readers. It must only be called once all in-flight requests have finished.
func (srv *Server) closeGeoIP() {
	srv.geoipWG.Wait()
	srv.geoipMu.Lock()
	readers := geoIPReaderSlice(srv.geoipReader)
	readers = append(readers, srv.geoipClosed...)
	srv.geoipReader = geoIPReaders{}
	srv.geoipClosed = nil
	srv.geoipMu.Unlock()
	for _, r := range readers {
		r.Close()
	}
}
