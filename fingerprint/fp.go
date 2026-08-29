package fingerprint

import (
	"encoding/json"
	"log"
	"net"
	"strings"
	"time"
)

type TLSDetails struct {
	Ciphers           []string      `json:"ciphers"`
	Extensions        []interface{} `json:"extensions"`
	RecordVersion     string        `json:"tls_version_record"`
	NegotiatedVersion string        `json:"tls_version_negotiated"`
	ServerName        string        `json:"server_name,omitempty"`
	NegotiatedCipher  string        `json:"negotiated_cipher,omitempty"`

	JA3     string `json:"ja3"`
	JA3Hash string `json:"ja3_hash"`

	JA4   string `json:"ja4"`
	JA4_r string `json:"ja4_r"`

	PeetPrint     string `json:"peetprint"`
	PeetPrintHash string `json:"peetprint_hash"`

	ClientRandom string `json:"client_random"`
	SessionID    string `json:"session_id"`
	RawBytes     string `json:"-"`
	RawB64       string `json:"-"`
}

type Http1Details struct {
	Headers                    []string `json:"headers"`
	HeaderOrderFingerprint     string   `json:"header_order_fingerprint,omitempty"`
	HeaderOrderFingerprintHash string   `json:"header_order_fingerprint_hash,omitempty"`
}

func (h1 *Http1Details) GetHeader(key string, toLower bool) string {
	for _, header := range h1.Headers {
		cur := strings.Index(header, ": ")
		if cur == -1 {
			continue
		}
		if strings.ToLower(strings.TrimSpace(header[:cur])) == strings.ToLower(key) {
			val := strings.TrimSpace(header[cur+2:])
			if toLower {
				return strings.ToLower(val)
			}
			return val
		}
	}
	return ""
}

type Http2Details struct {
	AkamaiFingerprint     string        `json:"akamai_fingerprint"`
	AkamaiFingerprintHash string        `json:"akamai_fingerprint_hash"`
	Settings              []string      `json:"settings,omitempty"`
	SendFrames            []ParsedFrame `json:"sent_frames"`
}

type Http3Details struct {
	Used0RTT                           bool               `json:"used_0rtt"`
	SupportsDatagrams                  bool               `json:"supports_datagrams"`
	SupportsStreamResetPartialDelivery bool               `json:"supports_stream_reset_partial_delivery"`
	Version                            uint32             `json:"version"`
	GSO                                bool               `json:"gso"`
	Settings                           []Http3SettingPair `json:"settings"`
	AkamaiFingerprint                  string             `json:"akamai_fingerprint"`
	AkamaiFingerprintHash              string             `json:"akamai_fingerprint_hash"`
	Headers                            []string           `json:"headers,omitempty"`
}

// Http3SettingPair represents a single HTTP/3 setting for fingerprinting
type Http3SettingPair struct {
	ID    uint64 `json:"id"`
	Name  string `json:"name"`
	Value uint64 `json:"value"`
}

type Http3Settings struct {
	EnableDatagrams       bool               `json:"enable_datagrams"`
	EnableExtendedConnect bool               `json:"enable_extended_connect"`
	Other                 map[uint64]uint64  `json:"other,omitempty"`
	RawSettings           []Http3SettingPair `json:"settings,omitempty"`
}

// IPDetails holds IPv4/IPv6 header fields extracted from captured TCP
// packets.
type IPDetails struct {
	DF          int    `json:"df,omitempty"`
	HDRLength   int    `json:"hdr_length,omitempty"`
	ID          int    `json:"id,omitempty"`
	MF          int    `json:"mf,omitempty"`
	NXT         int    `json:"nxt,omitempty"`
	OFF         int    `json:"off,omitempty"`
	PLEN        int    `json:"plen,omitempty"`
	Protocol    int    `json:"protocol,omitempty"`
	RF          int    `json:"rf,omitempty"`
	TOS         int    `json:"tos,omitempty"`
	TotalLength int    `json:"total_length,omitempty"`
	TTL         int    `json:"ttl,omitempty"`
	IPVersion   int    `json:"ip_version,omitempty"`
	DstIp       string `json:"dst_ip,omitempty"`
	SrcIP       string `json:"src_ip,omitempty"`
}

// TCPDetails holds TCP header fields extracted from captured TCP packets.
type TCPDetails struct {
	Ack                int    `json:"ack,omitempty"`
	Checksum           int    `json:"checksum,omitempty"`
	Flags              int    `json:"flags,omitempty"`
	HeaderLength       int    `json:"header_length,omitempty"`
	MSS                int    `json:"mss,omitempty"`
	OFF                int    `json:"off,omitempty"`
	Options            string `json:"options,omitempty"`
	OptionsOrder       string `json:"options_order,omitempty"`
	Seq                int    `json:"seq,omitempty"`
	Timestamp          int    `json:"timestamp,omitempty"`
	TimestampEchoReply int    `json:"timestamp_echo_reply,omitempty"`
	URP                int    `json:"urp,omitempty"`
	Window             int    `json:"window,omitempty"`
}

// TCPIPDetails bundles the IP and TCP fingerprints of a captured packet.
type TCPIPDetails struct {
	CapLen    int        `json:"cap_length,omitempty"`
	DstPort   int        `json:"dst_port,omitempty"`
	SrcPort   int        `json:"src_port,omitempty"`
	HeaderLen int        `json:"header_length,omitempty"`
	TS        []int      `json:"ts,omitempty"`
	IP        IPDetails  `json:"ip,omitempty"`
	TCP       TCPDetails `json:"tcp,omitempty"`
}

type Request struct {
	Conn        net.Conn      `json:"-"`
	ObservedAt  time.Time     `json:"observed_at"`
	Donate      string        `json:"donate"`
	IP          string        `json:"ip"`
	HTTPVersion string        `json:"http_version"`
	Path        string        `json:"path"`
	Method      string        `json:"method"`
	UserAgent   string        `json:"user_agent,omitempty"`
	TLS         *TLSDetails   `json:"tls"`
	TCPIP       *TCPIPDetails `json:"tcpip,omitempty"`
	Http1       *Http1Details `json:"http1,omitempty"`
	Http2       *Http2Details `json:"http2,omitempty"`
	Http3       *Http3Details `json:"http3,omitempty"`
}

func (req Request) CalcJa4() Request {
	if req.TLS != nil {
		// Use Quic JA4 for HTTP/3 connections
		if req.HTTPVersion == "h3" {
			req.TLS.JA4 = CalculateJa4QUIC(req.TLS)
			req.TLS.JA4_r = CalculateJa4QUIC_r(req.TLS)
		} else {
			req.TLS.JA4 = CalculateJa4(req.TLS)
			req.TLS.JA4_r = CalculateJa4_r(req.TLS)
		}
	}
	return req
}
func (req Request) ToJson() string {
	j, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		log.Println("Error marshalling response", err)
		return ""
	}
	return string(j)
}

type SmallResponse struct {
	JA3           string `json:"ja3"`
	JA3Hash       string `json:"ja3_hash"`
	JA4           string `json:"ja4"`
	JA4_r         string `json:"ja4_r"`
	Akamai        string `json:"akamai"`
	AkamaiHash    string `json:"akamai_hash"`
	PeetPrint     string `json:"peetprint"`
	PeetPrintHash string `json:"peetprint_hash"`
	HTTPVersion   string `json:"http_version"`
}

func (res SmallResponse) ToJson() string {
	j, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		log.Println("Error marshalling response", err)
		return ""
	}
	return string(j)
}

type Priority struct {
	Weight    int `json:"weight"`
	DependsOn int `json:"depends_on"`
	Exclusive int `json:"exclusive"`
}

type GoAway struct {
	LastStreamID uint32
	ErrCode      uint32
	DebugData    []byte
}

type ParsedFrame struct {
	Type      string    `json:"frame_type,omitempty"`
	Stream    uint32    `json:"stream_id,omitempty"`
	Length    uint32    `json:"length,omitempty"`
	Payload   []byte    `json:"payload,omitempty"`
	Headers   []string  `json:"headers,omitempty"`
	Settings  []string  `json:"settings,omitempty"`
	Increment uint32    `json:"increment,omitempty"`
	Flags     []string  `json:"flags,omitempty"`
	Priority  *Priority `json:"priority,omitempty"`
	GoAway    *GoAway   `json:"goaway,omitempty"`
}
