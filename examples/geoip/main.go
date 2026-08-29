// This example demonstrates automatic GeoIP lookups: the server downloads
// the latest MaxMind GeoLite2 Country, City and ASN databases (as tar.gz
// archives, refreshed daily) into a local directory, opens them, and
// populates the Country, City and ASN fields of every request. Each request
// returns the GeoIP information of the connecting client as JSON.
//
// Downloading requires a MaxMind license key (https://www.maxmind.com):
//
//	$ go run ./examples/geoip -path ./geoip -license YOUR_LICENSE_KEY
//	$ curl -k https://localhost:8443/
//
// With no license key the server still serves lookups from .mmdb files that
// already exist in -path (downloads are skipped). The loopback address has
// no GeoIP record, so local requests report empty ("has_data": false)
// records; run it on a public host to see data for real client IPs.
package main

import (
	"encoding/json"
	"flag"
	"log"

	"github.com/malivvan/server"
	"github.com/malivvan/server/autocert"
)

func main() {
	path := flag.String("path", "./geoip", "directory to store the GeoLite2 .mmdb databases in")
	license := flag.String("license", "", "MaxMind license key used to download the databases")
	flag.Parse()

	r := server.NewRouter()

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		w.Header().Set("Content-Type", "application/json")

		remote := r.RemoteAddr
		if remote == "" && r.Fingerprint != nil {
			remote = r.Fingerprint.IP
		}

		info := map[string]any{
			"ip": remote,
		}
		if r.Country != nil {
			info["country"] = map[string]any{
				"iso_code":             r.Country.Country.ISOCode,
				"name":                 r.Country.Country.Names.English,
				"registered_country":   r.Country.RegisteredCountry.ISOCode,
				"continent":            r.Country.Continent.Code,
				"is_in_european_union": r.Country.Country.IsInEuropeanUnion,
				"has_data":             r.Country.HasData(),
			}
		}
		if r.City != nil {
			subdivisions := make([]string, 0, len(r.City.Subdivisions))
			for _, s := range r.City.Subdivisions {
				subdivisions = append(subdivisions, s.ISOCode)
			}
			loc := map[string]any{
				"time_zone":       r.City.Location.TimeZone,
				"accuracy_radius": r.City.Location.AccuracyRadius,
			}
			if r.City.Location.Latitude != nil {
				loc["latitude"] = *r.City.Location.Latitude
			}
			if r.City.Location.Longitude != nil {
				loc["longitude"] = *r.City.Location.Longitude
			}
			info["city"] = map[string]any{
				"name":         r.City.City.Names.English,
				"geoname_id":   r.City.City.GeoNameID,
				"country":      r.City.Country.ISOCode,
				"subdivisions": subdivisions,
				"postal_code":  r.City.Postal.Code,
				"location":     loc,
				"has_data":     r.City.HasData(),
			}
		}
		if r.ASN != nil {
			info["asn"] = map[string]any{
				"autonomous_system_number":       r.ASN.AutonomousSystemNumber,
				"autonomous_system_organization": r.ASN.AutonomousSystemOrganization,
				"network":                        r.ASN.Network.String(),
				"has_data":                       r.ASN.HasData(),
			}
		}

		b, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			w.Write([]byte("{\"error\":\"failed to marshal GeoIP data\"}\n"))
			return
		}
		w.Write(append(b, '\n'))
	})

	srv := server.NewServer(":443")
	////////////////////////////////////////////////////////////
	acmeStore, err := autocert.NewFileStore("./certs")
	if err != nil {
		log.Fatalf("failed to create ACME file store: %v", err)
	}
	srv.ACME = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Store:      acmeStore,
		Email:      "malivvan@gmail.com",
		HostPolicy: autocert.HostWhitelist("srv.sovv.net"),
	}
	srv.TLS = srv.ACME.TLSConfig()
	///////////////////////////////////////////////////////////
	srv.Handler = r
	srv.GeoIP = &server.GeoIPConfig{
		Path:    *path,
		License: *license,
		Country: true,
		City:    true,
		ASN:     true,
	}
	if *license != "" {
		log.Printf("GeoIP: downloading GeoLite2 Country/City/ASN databases into %s and refreshing daily", *path)
	} else {
		log.Printf("GeoIP: no license key set - using existing .mmdb files in %s (downloads skipped)", *path)
	}
	log.Fatal(srv.ListenAndServe())
}
