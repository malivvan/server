package server

import (
	"bytes"
	"testing"

	"github.com/malivvan/http/http2"
	"github.com/malivvan/http/http2/hpack"
	"github.com/malivvan/server/fingerprint"
)

func TestParseHTTPVersion(t *testing.T) {
	cases := []struct {
		in        string
		wantMajor int
		wantMinor int
		wantErr   bool
	}{
		{"HTTP/2.0", 2, 0, false},
		{"HTTP/1.1", 1, 1, false},
		{"HTTP/1.0", 1, 0, false},
		{"HTTP/0.9", 0, 9, false},
		{"HTTP/3.0", 3, 0, false},
		{"HTTP/1", 0, 0, true},
		{"garbage", 0, 0, true},
		{"HTTP/1.1 extra", 0, 0, true},
	}

	for _, tc := range cases {
		major, minor, err := parseHTTPVersion(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseHTTPVersion(%q): expected error, got major=%d minor=%d", tc.in, major, minor)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseHTTPVersion(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if major != tc.wantMajor || minor != tc.wantMinor {
			t.Errorf("parseHTTPVersion(%q) = major=%d minor=%d, want major=%d minor=%d",
				tc.in, major, minor, tc.wantMajor, tc.wantMinor)
		}
	}
}

func TestParseHTTP1HeaderOrderFingerprint(t *testing.T) {
	req := parseHTTP1([]byte("GET /api/all HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\n\r\n"))
	if req.Http1 == nil {
		t.Fatal("expected HTTP/1 details")
	}
	if got, want := req.Http1.HeaderOrderFingerprint, "host|user-agent|accept"; got != want {
		t.Fatalf("header order fingerprint = %q, want %q", got, want)
	}
	if req.Http1.HeaderOrderFingerprintHash == "" {
		t.Fatal("expected header order fingerprint hash to be set")
	}
	if req.Http1.HeaderOrderFingerprintHash != "f5ee18ad318a9a2d717297c3e87623d1" {
		t.Fatalf("unexpected header order hash %q", req.Http1.HeaderOrderFingerprintHash)
	}
}

func TestParseHTTP2ContinuationHeaders(t *testing.T) {
	// A HEADERS frame whose block is split across a CONTINUATION frame must
	// still yield one complete HEADERS ParsedFrame on the channel, with all
	// decoded headers and the original flags (EndStream) preserved.
	var buf bytes.Buffer
	fr := http2.NewFramer(&buf, &buf)

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/api/all"})
	_ = enc.WriteField(hpack.HeaderField{Name: "user-agent", Value: "test-agent"})
	block := hbuf.Bytes()

	mid := len(block) / 2
	if mid == 0 {
		mid = 1
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: block[:mid],
		EndStream:     true,
		EndHeaders:    false,
	}); err != nil {
		t.Fatalf("failed to write HEADERS frame: %v", err)
	}
	if err := fr.WriteContinuation(1, true, block[mid:]); err != nil {
		t.Fatalf("failed to write CONTINUATION frame: %v", err)
	}

	c := make(chan fingerprint.ParsedFrame, 8)
	go parseHTTP2(fr, c)

	frame := <-c
	if frame.Type != "HEADERS" {
		t.Fatalf("expected a HEADERS frame, got %q", frame.Type)
	}
	if len(frame.Headers) != 3 {
		t.Fatalf("expected 3 decoded headers, got %v", frame.Headers)
	}
	foundEndStream := false
	for _, flag := range frame.Flags {
		if flag == "EndStream (0x1)" {
			foundEndStream = true
		}
	}
	if !foundEndStream {
		t.Fatalf("expected EndStream flag to be preserved, got %v", frame.Flags)
	}

	if frame := <-c; frame.Type != "ERROR_CLOSE" {
		t.Fatalf("expected ERROR_CLOSE after stream end, got %q", frame.Type)
	}
}
