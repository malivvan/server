package geoip

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	cityTestDB    = "testdata/GeoIP2-City-Test.mmdb"
	countryTestDB = "testdata/GeoIP2-Country-Test.mmdb"
	asnTestDB     = "testdata/GeoLite2-ASN-Test.mmdb"
)

func TestReaderCity(t *testing.T) {
	reader, err := Open(cityTestDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	testAddr := netip.MustParseAddr("81.2.69.160")
	record, err := reader.City(testAddr)
	if err != nil {
		t.Fatal(err)
	}

	m := reader.Metadata()
	if m.BinaryFormatMajorVersion != 2 || m.BinaryFormatMinorVersion != 0 {
		t.Errorf("metadata version = %d.%d; want 2.0", m.BinaryFormatMajorVersion, m.BinaryFormatMinorVersion)
	}
	if m.DatabaseType != "GeoIP2-City" {
		t.Errorf("DatabaseType = %q; want GeoIP2-City", m.DatabaseType)
	}
	if m.IPVersion != 6 {
		t.Errorf("IPVersion = %d; want 6", m.IPVersion)
	}

	if got := record.City.GeoNameID; got != 2643743 {
		t.Errorf("City.GeoNameID = %d; want 2643743", got)
	}
	if got := record.City.Names.English; got != "London" {
		t.Errorf("City.Names.English = %q; want London", got)
	}
	if got := record.Continent.Code; got != "EU" {
		t.Errorf("Continent.Code = %q; want EU", got)
	}
	if got := record.Country.ISOCode; got != "GB" {
		t.Errorf("Country.ISOCode = %q; want GB", got)
	}
	if got := record.Country.Names.English; got != "United Kingdom" {
		t.Errorf("Country.Names.English = %q; want United Kingdom", got)
	}
	if got := record.RegisteredCountry.ISOCode; got != "US" {
		t.Errorf("RegisteredCountry.ISOCode = %q; want US", got)
	}
	if record.Location.Latitude == nil || record.Location.Longitude == nil {
		t.Fatal("Location.Latitude/Longitude are nil")
	}
	if *record.Location.Latitude < 51.5141 || *record.Location.Latitude > 51.5143 {
		t.Errorf("Location.Latitude = %v; want ~51.5142", *record.Location.Latitude)
	}
	if *record.Location.Longitude < -0.0932 || *record.Location.Longitude > -0.0930 {
		t.Errorf("Location.Longitude = %v; want ~-0.0931", *record.Location.Longitude)
	}
	if got := record.Location.TimeZone; got != "Europe/London" {
		t.Errorf("Location.TimeZone = %q; want Europe/London", got)
	}
	if len(record.Subdivisions) == 0 {
		t.Fatal("Subdivisions is empty")
	}
	if got := record.Subdivisions[0].ISOCode; got != "ENG" {
		t.Errorf("Subdivisions[0].ISOCode = %q; want ENG", got)
	}

	// Network and IPAddress fields.
	if record.Traits.IPAddress != testAddr {
		t.Errorf("Traits.IPAddress = %v; want %v", record.Traits.IPAddress, testAddr)
	}
	if !record.Traits.Network.IsValid() || !record.Traits.Network.Contains(testAddr) {
		t.Errorf("Traits.Network = %v; want a valid prefix containing %v", record.Traits.Network, testAddr)
	}
}

func TestCountry(t *testing.T) {
	reader, err := Open(countryTestDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	record, err := reader.Country(netip.MustParseAddr("81.2.69.160"))
	if err != nil {
		t.Fatal(err)
	}
	if got := record.Continent.Code; got != "EU" {
		t.Errorf("Continent.Code = %q; want EU", got)
	}
	if got := record.Country.ISOCode; got != "GB" {
		t.Errorf("Country.ISOCode = %q; want GB", got)
	}
	if got := record.RegisteredCountry.ISOCode; got != "US" {
		t.Errorf("RegisteredCountry.ISOCode = %q; want US", got)
	}
}

func TestASN(t *testing.T) {
	reader, err := Open(asnTestDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	testAddr := netip.MustParseAddr("1.128.0.0")
	record, err := reader.ASN(testAddr)
	if err != nil {
		t.Fatal(err)
	}
	if got := record.AutonomousSystemNumber; got != 1221 {
		t.Errorf("AutonomousSystemNumber = %d; want 1221", got)
	}
	if got := record.AutonomousSystemOrganization; got != "Telstra Pty Ltd" {
		t.Errorf("AutonomousSystemOrganization = %q; want Telstra Pty Ltd", got)
	}
	if record.IPAddress != testAddr {
		t.Errorf("IPAddress = %v; want %v", record.IPAddress, testAddr)
	}
	if !record.Network.IsValid() || !record.Network.Contains(testAddr) {
		t.Errorf("Network = %v; want a valid prefix containing %v", record.Network, testAddr)
	}
}

func TestGeoLite2Types(t *testing.T) {
	for _, db := range []string{"testdata/GeoLite2-City-Test.mmdb", "testdata/GeoLite2-Country-Test.mmdb"} {
		reader, err := Open(db)
		if err != nil {
			t.Fatalf("Open(%s): %v", db, err)
		}
		if _, err := reader.City(netip.MustParseAddr("81.2.69.160")); err != nil {
			t.Errorf("City lookup on %s: %v", db, err)
		}
		if _, err := reader.Country(netip.MustParseAddr("81.2.69.160")); err != nil {
			t.Errorf("Country lookup on %s: %v", db, err)
		}
		if _, err := reader.ASN(netip.MustParseAddr("81.2.69.160")); err == nil {
			t.Errorf("ASN lookup on %s: expected InvalidMethodError", db)
		}
		reader.Close()
	}
}

func TestIsAnycast(t *testing.T) {
	for _, db := range []string{cityTestDB, countryTestDB} {
		reader, err := Open(db)
		if err != nil {
			t.Fatal(err)
		}
		record, err := reader.City(netip.MustParseAddr("214.1.1.0"))
		if err != nil {
			t.Fatal(err)
		}
		if !record.Traits.IsAnycast {
			t.Errorf("%s: IsAnycast = false; want true", db)
		}
		reader.Close()
	}
}

func TestHasData(t *testing.T) {
	reader, err := Open(cityTestDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	record, err := reader.City(netip.MustParseAddr("81.2.69.160"))
	if err != nil {
		t.Fatal(err)
	}
	if !record.HasData() {
		t.Error("record with data: HasData = false; want true")
	}

	emptyRecord, err := reader.City(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if emptyRecord.HasData() {
		t.Error("record without data: HasData = true; want false")
	}
	if emptyRecord.Traits.IPAddress != netip.MustParseAddr("192.168.1.1") {
		t.Error("IPAddress should be set even when no data found")
	}
	if emptyRecord.Traits.Network == (netip.Prefix{}) {
		t.Error("Network should be set even when no data found")
	}

	var emptyNames Names
	if emptyNames.HasData() {
		t.Error("empty Names: HasData = true; want false")
	}
	var emptyASN ASN
	if emptyASN.HasData() {
		t.Error("empty ASN: HasData = true; want false")
	}
	if !(ASN{AutonomousSystemNumber: 123}).HasData() {
		t.Error("ASN with data: HasData = false; want true")
	}
}

func TestInvalidMethod(t *testing.T) {
	reader, err := Open(asnTestDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	_, err = reader.City(netip.MustParseAddr("1.128.0.0"))
	var invalid InvalidMethodError
	if !errors.As(err, &invalid) {
		t.Fatalf("City on ASN db: err = %v; want InvalidMethodError", err)
	}
	if !strings.Contains(err.Error(), "ASN") || !strings.Contains(err.Error(), "City") {
		t.Errorf("error %q does not mention method and database", err)
	}
}

func TestUnknownDatabaseType(t *testing.T) {
	// A valid MMDB file with an unsupported database type: the
	// GeoIP2-Anonymous-IP test database is not ported.
	reader, err := maxminddb.Open("testdata/GeoIP2-Anonymous-IP-Test.mmdb")
	if err != nil {
		t.Fatalf("maxminddb.Open: %v", err)
	}
	_, err = getDBType(reader)
	var unknown UnknownDatabaseTypeError
	if !errors.As(err, &unknown) {
		t.Fatalf("err = %v; want UnknownDatabaseTypeError", err)
	}
}

func TestOpenBytes(t *testing.T) {
	data, err := os.ReadFile(cityTestDB)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	record, err := reader.City(netip.MustParseAddr("81.2.69.160"))
	if err != nil {
		t.Fatal(err)
	}
	if got := record.Country.ISOCode; got != "GB" {
		t.Errorf("Country.ISOCode = %q; want GB", got)
	}
}
