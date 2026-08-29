package fingerprint

import (
	"strings"
	"testing"
)

func TestGetSettingsFingerprintSkipsMalformedSettings(t *testing.T) {
	frames := []ParsedFrame{
		{
			Type: "SETTINGS",
			Settings: []string{
				"HEADER_TABLE_SIZE = 65536",
				"this is not a valid setting",
				"INITIAL_WINDOW_SIZE = 6291456",
			},
		},
	}

	fp := GetAkamaiFingerprint(frames)
	if strings.Contains(fp, "error") {
		t.Fatalf("fingerprint must never contain the literal %q, got %q", "error", fp)
	}
	if !strings.HasPrefix(fp, "1:65536;4:6291456") {
		t.Fatalf("expected malformed settings to be skipped, got %q", fp)
	}
}

func TestGetHeaderOrderFingerprintAnyPseudoHeaderCount(t *testing.T) {
	cases := []struct {
		headers []string
		want    string
	}{
		{[]string{":method: GET", ":path: /", ":scheme: https", ":authority: example.com"}, "m,p,s,a"},
		{[]string{":method: GET"}, "m"},
		{[]string{"user-agent: curl", ":method: GET"}, "m"},
		{nil, ""},
	}

	for _, tc := range cases {
		frames := []ParsedFrame{{Type: "HEADERS", Headers: tc.headers}}
		got := getHeaderOrderFingerprint(frames)
		if got != tc.want {
			t.Errorf("getHeaderOrderFingerprint(%v) = %q, want %q", tc.headers, got, tc.want)
		}
	}
}

func TestGetWindowUpdateFingerprintAbsentSentinel(t *testing.T) {
	// No WINDOW_UPDATE frame: must be "0" (consistent with priority), not "00"
	frames := []ParsedFrame{{Type: "SETTINGS", Settings: []string{"HEADER_TABLE_SIZE = 4096"}}}
	fp := GetAkamaiFingerprint(frames)
	if !strings.HasSuffix(fp, "|0|0|") {
		t.Fatalf("expected absent window-update/priority to render as 0, got %q", fp)
	}

	frames = append(frames, ParsedFrame{Type: "WINDOW_UPDATE", Increment: 12345})
	fp = GetAkamaiFingerprint(frames)
	if !strings.Contains(fp, "12345|") {
		t.Fatalf("expected window-update increment in fingerprint, got %q", fp)
	}
}

func TestGetHTTP1HeaderOrderFingerprint(t *testing.T) {
	headers := []string{
		"Host: example.com",
		"User-Agent: curl/8.0",
		"Accept: */*",
	}
	got := GetHTTP1HeaderOrderFingerprint(headers)
	want := "host|user-agent|accept"
	if got != want {
		t.Fatalf("GetHTTP1HeaderOrderFingerprint() = %q, want %q", got, want)
	}
}
