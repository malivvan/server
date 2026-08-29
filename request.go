package server

import (
	"context"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/malivvan/http"
	"github.com/malivvan/server/fingerprint"
	"github.com/malivvan/server/geoip"
)

// Request is the request handed to a Handler. It embeds the standard
// *http.Request (URL, Header, Method, Host, RemoteAddr, Body, ...) and carries
// the fingerprint details collected for this connection.
type Request struct {
	*http.Request

	// Fingerprint holds the full fingerprint data for this request: TLS
	// details (JA3, JA4, PeetPrint, ...) plus the protocol-specific HTTP/1,
	// HTTP/2 or HTTP/3 details.
	Fingerprint *fingerprint.Request

	// Pattern is the routing pattern that matched the request path, set by
	// the router while routing the request (e.g. "/users/{userID}/posts").
	Pattern string

	// Country, City and ASN hold the GeoIP lookup results for the request's
	// remote address. Each is populated (possibly with an empty record when
	// the database has no data for the address) when the server's GeoIP
	// config enables the corresponding database, and is nil otherwise or
	// when the lookup fails.
	Country *geoip.Country
	City    *geoip.City
	ASN     *geoip.ASN

	// pathValues holds the URL path values captured by the router,
	// accessible via PathValue.
	pathValues map[string]string
}

// PathValue returns the value for the named path segment, or "" if the
// segment has no value for this request.
func (r *Request) PathValue(key string) string {
	if r == nil || r.pathValues == nil {
		return ""
	}
	return r.pathValues[key]
}

// SetPathValue sets the value for the named path segment. It is used by the
// router to populate the values captured while matching the request path.
func (r *Request) SetPathValue(key, value string) {
	if r == nil {
		return
	}
	if r.pathValues == nil {
		r.pathValues = make(map[string]string)
	}
	r.pathValues[key] = value
}

// WithContext returns a shallow copy of r with its context changed to ctx.
// Unlike the embedded *http.Request.WithContext, the result keeps the server
// Request fields (Fingerprint, Pattern and path values), so it can be
// assigned back to r in middlewares.
func (r *Request) WithContext(ctx context.Context) *Request {
	if r == nil {
		return nil
	}
	r2 := new(Request)
	*r2 = *r
	r2.Request = r.Request.WithContext(ctx)
	return r2
}

// httpRequestFromFprint builds a standard *http.Request from a parsed
// HTTP/1 request (the header order, method, path and version carried by the
// fingerprint request).
func httpRequestFromFprint(req fingerprint.Request) *http.Request {
	r := &http.Request{
		Method:     req.Method,
		Proto:      req.HTTPVersion,
		RemoteAddr: req.IP,
		Header:     make(http.Header),
	}
	if major, minor, err := parseHTTPVersion(req.HTTPVersion); err == nil {
		r.ProtoMajor, r.ProtoMinor = major, minor
	} else {
		r.ProtoMajor, r.ProtoMinor = 1, 1
	}

	if u, err := url.ParseRequestURI(req.Path); err == nil {
		r.URL = u
	} else {
		r.URL = &url.URL{Path: req.Path}
	}
	r.RequestURI = req.Path

	if req.Http1 != nil {
		for _, line := range req.Http1.Headers {
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			r.Header.Add(textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(key)), strings.TrimSpace(value))
		}
	}

	// Per RFC 7230 the Host header is promoted to Request.Host.
	if host := r.Header.Get("Host"); host != "" {
		r.Host = host
		r.Header.Del("Host")
	}
	r.ContentLength = contentLength(r.Header.Get("Content-Length"))

	return r
}

// httpRequestFromH2Headers builds a standard *http.Request from the decoded
// HTTP/2 pseudo- and regular headers of the first HEADERS frame.
func httpRequestFromH2Headers(headers []string) *http.Request {
	r := &http.Request{
		Method:     "GET",
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Header:     make(http.Header),
	}
	for _, h := range headers {
		key, value, ok := strings.Cut(h, ": ")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		switch key {
		case ":method":
			r.Method = value
		case ":path":
			if u, err := url.ParseRequestURI(value); err == nil {
				r.URL = u
			} else {
				r.URL = &url.URL{Path: value}
			}
			r.RequestURI = value
		case ":authority":
			r.Host = value
		case ":scheme":
			if r.URL == nil {
				r.URL = &url.URL{}
			}
			r.URL.Scheme = value
		default:
			r.Header.Add(textproto.CanonicalMIMEHeaderKey(key), value)
		}
	}
	if r.URL == nil {
		r.URL = &url.URL{}
	}
	return r
}

// contentLength parses a Content-Length header value; -1 when absent or
// invalid.
func contentLength(v string) int64 {
	if v == "" {
		return -1
	}
	var n int64
	for _, c := range v {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int64(c-'0')
	}
	return n
}
