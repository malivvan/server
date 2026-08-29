package server

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/malivvan/http/http2"
	"github.com/malivvan/http/http2/hpack"
	"github.com/malivvan/server/fingerprint"
)

// parseHeaderValue safely extracts the value from a header string "key: value"
func parseHeaderValue(header, prefix string) string {
	if !strings.HasPrefix(strings.ToLower(header), strings.ToLower(prefix)) {
		return ""
	}
	parts := strings.SplitN(header, ": ", 2)
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// parseHTTP1 parses the raw bytes of an HTTP/1 request (request line plus
// headers) into fingerprint request data.
func parseHTTP1(request []byte) fingerprint.Request {
	// Split the request into lines
	lines := strings.Split(string(request), "\r\n")
	if len(lines) == 0 {
		return fingerprint.Request{
			HTTPVersion: "--",
			Method:      "--",
			Path:        "--",
			Http1:       &fingerprint.Http1Details{},
		}
	}

	// Split the first line into the method, path and http version
	firstLine := strings.Split(lines[0], " ")

	// Split the headers into an array
	var headers []string
	var userAgent string
	for _, line := range lines {
		if strings.Contains(line, ":") {
			headers = append(headers, line)
			if strings.HasPrefix(strings.ToLower(line), "user-agent") {
				if val := parseHeaderValue(line, ""); val != "" {
					userAgent = strings.TrimSpace(val)
				}
			}
		}
	}

	if len(firstLine) != 3 {
		return fingerprint.Request{
			HTTPVersion: "--",
			Method:      "--",
			Path:        "--",
			Http1:       &fingerprint.Http1Details{},
		}
	}
	headerOrder := fingerprint.GetHTTP1HeaderOrderFingerprint(headers)
	var headerOrderHash string
	if headerOrder != "" {
		headerOrderHash = fingerprint.GetMD5Hash(headerOrder)
	}

	return fingerprint.Request{
		HTTPVersion: firstLine[2],
		Path:        firstLine[1],
		Method:      firstLine[0],
		UserAgent:   userAgent,
		Http1: &fingerprint.Http1Details{
			Headers:                    headers,
			HeaderOrderFingerprint:     headerOrder,
			HeaderOrderFingerprintHash: headerOrderHash,
		},
	}
}

// parseHTTP2 reads frames from the framer and delivers them as ParsedFrames
// on the channel. A HEADERS frame may span multiple frames: the header block
// fragment continues in CONTINUATION frames until END_HEADERS.
func parseHTTP2(f *http2.Framer, c chan fingerprint.ParsedFrame) {
	// pendingBlock reuses its backing array across accumulations via
	// append(pendingBlock[:0], ...).
	var pendingBlock []byte
	var pendingFrame *fingerprint.ParsedFrame

	for {
		frame, err := f.ReadFrame()
		if err != nil {
			r := "ERROR_CLOSE"
			if strings.HasSuffix(err.Error(), "unknown certificate") {
				r = "ERROR"
			}
			c <- fingerprint.ParsedFrame{Type: r}
			return
		}

		p := fingerprint.ParsedFrame{}
		p.Type = frame.Header().Type.String()
		p.Stream = frame.Header().StreamID
		p.Length = frame.Header().Length
		p.Flags = fingerprint.GetAllFlags(frame)

		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			p.Settings = []string{}
			_ = frame.ForeachSetting(func(s http2.Setting) error {
				setting := fmt.Sprintf("%q", s)
				setting = strings.Replace(setting, "\"", "", -1)
				setting = strings.Replace(setting, "[", "", -1)
				setting = strings.Replace(setting, "]", "", -1)

				// SETTINGS_NO_RFC7540_PRIORITIES
				// https://www.rfc-editor.org/rfc/rfc9218.html#section-2.1
				// https://github.com/golang/go/issues/69917
				// TODO: when net/http2 is updated to support it, remove this as it won't be needed (this is ugly code too)
				if strings.HasPrefix(setting, "UNKNOWN_SETTING_9 = ") {
					setting = strings.ReplaceAll(setting, "UNKNOWN_SETTING_9", "NO_RFC7540_PRIORITIES")
				}

				p.Settings = append(p.Settings, setting)
				return nil
			})
		case *http2.HeadersFrame:
			if pendingFrame != nil {
				// New HEADERS before the previous block completed (RFC 7540 §4.3)
				c <- fingerprint.ParsedFrame{Type: "ERROR"}
				return
			}
			pendingBlock = append(pendingBlock[:0], frame.HeaderBlockFragment()...)
			pendingFrame = &p
			if frame.HasPriority() {
				prio := fingerprint.Priority{}
				p.Priority = &prio
				// 6.2: Weight: An 8-bit weight for the stream; Add one to the value to obtain a weight between 1 and 256
				p.Priority.Weight = int(frame.Priority.Weight) + 1
				p.Priority.DependsOn = int(frame.Priority.StreamDep)
				if frame.Priority.Exclusive {
					p.Priority.Exclusive = 1
				}
			}
			if !frame.HeadersEnded() {
				continue // rest of the block arrives in CONTINUATION frames
			}
			headers, err := decodeHeaderBlock(pendingBlock)
			if err != nil {
				c <- fingerprint.ParsedFrame{Type: "ERROR"}
				return
			}
			p.Headers = headers
			pendingBlock = nil
			pendingFrame = nil
		case *http2.ContinuationFrame:
			if pendingFrame == nil {
				// CONTINUATION without a preceding HEADERS frame
				c <- fingerprint.ParsedFrame{Type: "ERROR"}
				return
			}
			pendingBlock = append(pendingBlock, frame.HeaderBlockFragment()...)
			if frame.HeadersEnded() {
				headers, err := decodeHeaderBlock(pendingBlock)
				if err != nil {
					c <- fingerprint.ParsedFrame{Type: "ERROR"}
					return
				}
				pendingFrame.Headers = headers
				// Deliver the completed HEADERS frame now; its flags (e.g.
				// EndStream) were captured when the HEADERS frame arrived.
				c <- *pendingFrame
				pendingBlock = nil
				pendingFrame = nil
			}
			continue
		case *http2.DataFrame:
			p.Payload = frame.Data()
		case *http2.WindowUpdateFrame:
			p.Increment = frame.Increment
		case *http2.PriorityFrame:
			prio := fingerprint.Priority{}
			p.Priority = &prio
			// 6.3: Weight: An 8-bit weight for the stream; Add one to the value to obtain a weight between 1 and 256
			p.Priority.Weight = int(frame.PriorityParam.Weight) + 1
			p.Priority.DependsOn = int(frame.PriorityParam.StreamDep)
			if frame.PriorityParam.Exclusive {
				p.Priority.Exclusive = 1
			}
		case *http2.GoAwayFrame:
			p.GoAway = &fingerprint.GoAway{}
			p.GoAway.LastStreamID = frame.LastStreamID
			p.GoAway.ErrCode = uint32(frame.ErrCode)
			p.GoAway.DebugData = frame.DebugData()
		}

		c <- p
	}
}

// decodeHeaderBlock decodes a (possibly accumulated) HPACK header block into
// the "name: value" strings used for fingerprinting.
func decodeHeaderBlock(block []byte) ([]string, error) {
	d := hpack.NewDecoder(4096, func(hf hpack.HeaderField) {})
	d.SetEmitEnabled(true)
	h2Headers, err := d.DecodeFull(block)
	if err != nil {
		return nil, err
	}

	var headers []string
	for _, h := range h2Headers {
		h := fmt.Sprintf("%q: %q", h.Name, h.Value)
		h = strings.Trim(h, "\"")
		h = strings.Replace(h, "\": \"", ": ", -1)
		headers = append(headers, h)
	}
	return headers, nil
}

var httpVersionRegex = regexp.MustCompile(`(?m)^HTTP/(\d{1,2})\.(\d{1,2})$`)

func parseHTTPVersion(version string) (major int, minor int, err error) {
	matches := httpVersionRegex.FindStringSubmatch(version)
	if len(matches) != 3 {
		return 0, 0, fmt.Errorf("invalid HTTP version format: %s", version)
	}
	major, err = strconv.Atoi(matches[1])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid major version: %s", matches[1])
	}
	minor, err = strconv.Atoi(matches[2])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid minor version: %s", matches[2])
	}
	return major, minor, nil
}
