package fingerprint

import "strings"

// GetHTTP1HeaderOrderFingerprint returns a pipe-separated, lowercased list of
// header names in the exact order they were sent by the client, e.g.
// "host|user-agent|accept|accept-language|accept-encoding|connection".
// Header names are a strong signal for HTTP/1 client fingerprinting because
// different clients emit them in different orders.
func GetHTTP1HeaderOrderFingerprint(headers []string) string {
	var names []string
	for _, header := range headers {
		idx := strings.Index(header, ":")
		if idx == -1 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(header[:idx]))
		if name != "" {
			names = append(names, name)
		}
	}
	return strings.Join(names, "|")
}
