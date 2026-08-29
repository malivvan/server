package geoip

import "net/netip"

// Names contains localized names for geographic entities.
type Names struct {
	// German localized name
	German string `json:"de,omitzero" maxminddb:"de"`
	// English localized name
	English string `json:"en,omitzero" maxminddb:"en"`
	// Spanish localized name
	Spanish string `json:"es,omitzero" maxminddb:"es"`
	// French localized name
	French string `json:"fr,omitzero" maxminddb:"fr"`
	// Japanese localized name
	Japanese string `json:"ja,omitzero" maxminddb:"ja"`
	// BrazilianPortuguese localized name (pt-BR)
	BrazilianPortuguese string `json:"pt-BR,omitzero" maxminddb:"pt-BR"` //nolint:tagliatelle,lll // pt-BR matches MMDB format
	// Russian localized name
	Russian string `json:"ru,omitzero" maxminddb:"ru"`
	// SimplifiedChinese localized name (zh-CN)
	SimplifiedChinese string `json:"zh-CN,omitzero" maxminddb:"zh-CN"` //nolint:tagliatelle // zh-CN matches MMDB format
}

var (
	zeroNames              Names
	zeroContinent          Continent
	zeroLocation           Location
	zeroRepresentedCountry RepresentedCountry
	zeroCityRecord         CityRecord
	zeroCityPostal         CityPostal
	zeroCitySubdivision    CitySubdivision
	zeroCountryRecord      CountryRecord
	zeroCityTraits         CityTraits
	zeroCountryTraits      CountryTraits
)

// HasData returns true if the Names struct has any localized names.
func (n Names) HasData() bool {
	return n != zeroNames
}

// Continent contains data for the continent record associated with an IP address.
type Continent struct {
	// Names contains localized names for the continent
	Names Names `json:"names,omitzero" maxminddb:"names"`
	// Code is a two character continent code like "NA" (North America) or
	// "OC" (Oceania)
	Code string `json:"code,omitzero" maxminddb:"code"`
	// GeoNameID for the continent
	GeoNameID uint `json:"geoname_id,omitzero" maxminddb:"geoname_id"`
}

// HasData returns true if the Continent has any data.
func (c Continent) HasData() bool {
	return c != zeroContinent
}

// Location contains data for the location record associated with an IP address.
type Location struct {
	// Latitude is the approximate latitude of the location associated with
	// the IP address. This value is not precise and should not be used to
	// identify a particular address or household. Will be nil if not present
	// in the database.
	Latitude *float64 `json:"latitude,omitzero" maxminddb:"latitude"`
	// Longitude is the approximate longitude of the location associated with
	// the IP address. This value is not precise and should not be used to
	// identify a particular address or household. Will be nil if not present
	// in the database.
	Longitude *float64 `json:"longitude,omitzero" maxminddb:"longitude"`
	// TimeZone is the time zone associated with location, as specified by
	// the IANA Time Zone Database (e.g., "America/New_York")
	TimeZone string `json:"time_zone,omitzero" maxminddb:"time_zone"`
	// MetroCode is a metro code for targeting advertisements.
	//
	// Deprecated: Metro codes are no longer maintained and should not be used.
	MetroCode uint `json:"metro_code,omitzero" maxminddb:"metro_code"`
	// AccuracyRadius is the approximate accuracy radius in kilometers around
	// the latitude and longitude. This is the radius where we have a 67%
	// confidence that the device using the IP address resides within the
	// circle.
	AccuracyRadius uint16 `json:"accuracy_radius,omitzero" maxminddb:"accuracy_radius"`
}

// HasData returns true if the Location has any data.
func (l Location) HasData() bool {
	return l != zeroLocation
}

// HasCoordinates returns true if both latitude and longitude are present.
func (l Location) HasCoordinates() bool {
	return l.Latitude != nil && l.Longitude != nil
}

// RepresentedCountry contains data for the represented country associated
// with an IP address. The represented country is the country represented
// by something like a military base or embassy.
type RepresentedCountry struct {
	// Names contains localized names for the represented country
	Names Names `json:"names,omitzero" maxminddb:"names"`
	// ISOCode is the two-character ISO 3166-1 alpha code for the represented
	// country. See https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2
	ISOCode string `json:"iso_code,omitzero" maxminddb:"iso_code"`
	// Type is a string indicating the type of entity that is representing
	// the country. Currently this is only "military" but may expand in the future.
	Type string `json:"type,omitzero" maxminddb:"type"`
	// GeoNameID for the represented country
	GeoNameID uint `json:"geoname_id,omitzero" maxminddb:"geoname_id"`
	// IsInEuropeanUnion is true if the represented country is a member
	// state of the European Union
	IsInEuropeanUnion bool `json:"is_in_european_union,omitzero" maxminddb:"is_in_european_union"`
}

// HasData returns true if the RepresentedCountry has any data.
func (r RepresentedCountry) HasData() bool {
	return r != zeroRepresentedCountry
}

// CityRecord contains city data for City database records.
type CityRecord struct {
	// Names contains localized names for the city
	Names Names `json:"names,omitzero" maxminddb:"names"`
	// GeoNameID for the city
	GeoNameID uint `json:"geoname_id,omitzero" maxminddb:"geoname_id"`
}

// HasData returns true if the CityRecord has any data.
func (c CityRecord) HasData() bool {
	return c != zeroCityRecord
}

// CityPostal contains postal data for City database records.
type CityPostal struct {
	// Code is the postal code of the location. Postal codes are not
	// available for all countries.
	// In some countries, this will only contain part of the postal code.
	Code string `json:"code,omitzero" maxminddb:"code"`
}

// HasData returns true if the CityPostal has any data.
func (p CityPostal) HasData() bool {
	return p != zeroCityPostal
}

// CitySubdivision contains subdivision data for City database records.
type CitySubdivision struct {
	Names     Names  `json:"names,omitzero"      maxminddb:"names"`
	ISOCode   string `json:"iso_code,omitzero"   maxminddb:"iso_code"`
	GeoNameID uint   `json:"geoname_id,omitzero" maxminddb:"geoname_id"`
}

// HasData returns true if the CitySubdivision has any data.
func (s CitySubdivision) HasData() bool {
	return s != zeroCitySubdivision
}

// CountryRecord contains country data for City and Country database records.
type CountryRecord struct {
	// Names contains localized names for the country
	Names Names `json:"names,omitzero" maxminddb:"names"`
	// ISOCode is the two-character ISO 3166-1 alpha code for the country.
	// See https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2
	ISOCode string `json:"iso_code,omitzero" maxminddb:"iso_code"`
	// GeoNameID for the country
	GeoNameID uint `json:"geoname_id,omitzero" maxminddb:"geoname_id"`
	// IsInEuropeanUnion is true if the country is a member state of the
	// European Union
	IsInEuropeanUnion bool `json:"is_in_european_union,omitzero" maxminddb:"is_in_european_union"`
}

// HasData returns true if the CountryRecord has any data.
func (c CountryRecord) HasData() bool {
	return c != zeroCountryRecord
}

// CityTraits contains traits data for City database records.
type CityTraits struct {
	// IPAddress is the IP address used during the lookup
	IPAddress netip.Addr `json:"ip_address,omitzero" maxminddb:"-"`
	// Network is the network prefix for this record. This is the largest
	// network where all of the fields besides IPAddress have the same value.
	Network netip.Prefix `json:"network,omitzero" maxminddb:"-"`
	// IsAnycast is true if the IP address belongs to an anycast network.
	// See https://en.wikipedia.org/wiki/Anycast
	IsAnycast bool `json:"is_anycast,omitzero" maxminddb:"is_anycast"`
}

// HasData returns true if the CityTraits has any data (excluding Network and IPAddress).
func (t CityTraits) HasData() bool {
	cmp := t
	cmp.Network = zeroCityTraits.Network
	cmp.IPAddress = zeroCityTraits.IPAddress
	return cmp != zeroCityTraits
}

// CountryTraits contains traits data for Country database records.
type CountryTraits struct {
	// IPAddress is the IP address used during the lookup
	IPAddress netip.Addr `json:"ip_address,omitzero" maxminddb:"-"`
	// Network is the largest network prefix where all fields besides
	// IPAddress have the same value.
	Network netip.Prefix `json:"network,omitzero" maxminddb:"-"`
	// IsAnycast is true if the IP address belongs to an anycast network.
	// See https://en.wikipedia.org/wiki/Anycast
	IsAnycast bool `json:"is_anycast,omitzero" maxminddb:"is_anycast"`
}

// HasData returns true if the CountryTraits has any data (excluding Network and IPAddress).
func (t CountryTraits) HasData() bool {
	cmp := t
	cmp.Network = zeroCountryTraits.Network
	cmp.IPAddress = zeroCountryTraits.IPAddress
	return cmp != zeroCountryTraits
}

// The City struct corresponds to the data in the GeoIP2/GeoLite2 City
// databases.
type City struct {
	// Traits contains various traits associated with the IP address
	Traits CityTraits `json:"traits,omitzero" maxminddb:"traits"`
	// Postal contains data for the postal record associated with the IP address
	Postal CityPostal `json:"postal,omitzero" maxminddb:"postal"`
	// Continent contains data for the continent record associated with the IP address
	Continent Continent `json:"continent,omitzero" maxminddb:"continent"`
	// City contains data for the city record associated with the IP address
	City CityRecord `json:"city,omitzero" maxminddb:"city"`
	// Subdivisions contains data for the subdivisions associated with the IP
	// address. The subdivisions array is ordered from largest to smallest. For
	// instance, the response for Oxford in the United Kingdom would have England
	// as the first element and Oxfordshire as the second element.
	Subdivisions []CitySubdivision `json:"subdivisions,omitzero" maxminddb:"subdivisions"`
	// RepresentedCountry contains data for the represented country associated
	// with the IP address. The represented country is the country represented
	// by something like a military base or embassy.
	RepresentedCountry RepresentedCountry `json:"represented_country,omitzero" maxminddb:"represented_country"`
	// Country contains data for the country record associated with the IP
	// address. This record represents the country where MaxMind believes the IP
	// is located.
	Country CountryRecord `json:"country,omitzero" maxminddb:"country"`
	// RegisteredCountry contains data for the registered country associated
	// with the IP address. This record represents the country where the ISP has
	// registered the IP block and may differ from the user's country.
	RegisteredCountry CountryRecord `json:"registered_country,omitzero" maxminddb:"registered_country"`
	// Location contains data for the location record associated with the IP
	// address
	Location Location `json:"location,omitzero" maxminddb:"location"`
}

// HasData returns true if any GeoIP data was found for the IP in the City database.
// This excludes the Network and IPAddress fields which are always populated for found IPs.
func (c City) HasData() bool {
	return c.Traits.HasData() || c.Postal.HasData() || c.Continent.HasData() ||
		c.City.HasData() || c.hasSubdivisionsData() || c.RepresentedCountry.HasData() ||
		c.Country.HasData() || c.RegisteredCountry.HasData() || c.Location.HasData()
}

func (c City) hasSubdivisionsData() bool {
	for _, sub := range c.Subdivisions {
		if sub.HasData() {
			return true
		}
	}
	return false
}

// The Country struct corresponds to the data in the GeoIP2/GeoLite2
// Country databases.
type Country struct {
	// Traits contains various traits associated with the IP address
	Traits CountryTraits `json:"traits,omitzero" maxminddb:"traits"`
	// Continent contains data for the continent record associated with the IP address
	Continent Continent `json:"continent,omitzero" maxminddb:"continent"`
	// RepresentedCountry contains data for the represented country associated
	// with the IP address. The represented country is the country represented
	// by something like a military base or embassy.
	RepresentedCountry RepresentedCountry `json:"represented_country,omitzero" maxminddb:"represented_country"`
	// Country contains data for the country record associated with the IP
	// address. This record represents the country where MaxMind believes the IP
	// is located.
	Country CountryRecord `json:"country,omitzero" maxminddb:"country"`
	// RegisteredCountry contains data for the registered country associated
	// with the IP address. This record represents the country where the ISP has
	// registered the IP block and may differ from the user's country.
	RegisteredCountry CountryRecord `json:"registered_country,omitzero" maxminddb:"registered_country"`
}

// HasData returns true if any GeoIP data was found for the IP in the Country database.
// This excludes the Network and IPAddress fields which are always populated for found IPs.
func (c Country) HasData() bool {
	return c.Continent.HasData() || c.RepresentedCountry.HasData() ||
		c.Country.HasData() || c.RegisteredCountry.HasData() || c.Traits.HasData()
}

// The ASN struct corresponds to the data in the GeoLite2 ASN database.
type ASN struct {
	// IPAddress is the IP address used during the lookup
	IPAddress netip.Addr `json:"ip_address,omitzero" maxminddb:"-"`
	// Network is the largest network prefix where all fields besides
	// IPAddress have the same value.
	Network netip.Prefix `json:"network,omitzero" maxminddb:"-"`
	// AutonomousSystemOrganization for the registered autonomous system number.
	AutonomousSystemOrganization string `json:"autonomous_system_organization,omitzero" maxminddb:"autonomous_system_organization"` //nolint:lll
	// AutonomousSystemNumber for the IP address.
	AutonomousSystemNumber uint `json:"autonomous_system_number,omitzero" maxminddb:"autonomous_system_number"` //nolint:lll
}

// HasData returns true if any data was found for the IP in the ASN database.
// This excludes the Network and IPAddress fields which are always populated for found IPs.
func (a ASN) HasData() bool {
	return a.AutonomousSystemNumber != 0 || a.AutonomousSystemOrganization != ""
}
