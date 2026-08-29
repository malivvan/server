package fingerprint

import (
	"testing"

	"github.com/malivvan/gopacket/layers"
)

func TestParseTCPOptions(t *testing.T) {
	opts := []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindWindowScale, OptionData: []byte{0x07}},
		{OptionType: layers.TCPOptionKindSACKPermitted},
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02}},
		{OptionType: layers.TCPOptionKindEndList},
	}

	if got, want := parseTCPOptions(opts), "MSS,Nop,WindowScale,SACKPermitted,Timestamps,EndList"; got != want {
		t.Fatalf("parseTCPOptions = %q, want %q", got, want)
	}
	if got, want := parseTCPOptionsOrder(opts), "2,1,3,4,8,0"; got != want {
		t.Fatalf("parseTCPOptionsOrder = %q, want %q", got, want)
	}

	// Unknown option kinds are reported numerically.
	unknown := []layers.TCPOption{{OptionType: 0x1e, OptionData: []byte{0x01}}}
	if got := parseTCPOptions(unknown); got != "Unknown(30)" {
		t.Fatalf("unknown option = %q", got)
	}

	if got := parseTCPOptions(nil); got != "" {
		t.Fatalf("empty options = %q, want empty string", got)
	}
	if got := parseTCPOptionsOrder(nil); got != "" {
		t.Fatalf("empty options order = %q, want empty string", got)
	}
}

func TestTCPOptionValues(t *testing.T) {
	opts := []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}}, // 1460
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x3c}},
	}
	if got, want := tcpMSS(opts), 1460; got != want {
		t.Fatalf("tcpMSS = %d, want %d", got, want)
	}
	if got, want := tcpTimestamp(opts), 42; got != want {
		t.Fatalf("tcpTimestamp = %d, want %d", got, want)
	}
	if got, want := tcpTimestampEchoReply(opts), 60; got != want {
		t.Fatalf("tcpTimestampEchoReply = %d, want %d", got, want)
	}

	// Truncated options are ignored.
	short := []layers.TCPOption{
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05}},
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{0x00}},
	}
	if got := tcpMSS(short); got != 0 {
		t.Fatalf("truncated MSS = %d, want 0", got)
	}
	if got := tcpTimestamp(short); got != 0 {
		t.Fatalf("truncated timestamp = %d, want 0", got)
	}
}

func TestTCPFlags(t *testing.T) {
	tcp := &layers.TCP{SYN: true, ACK: true}
	if got, want := tcpFlags(tcp), 0x12; got != want {
		t.Fatalf("tcpFlags(SYN|ACK) = %#x, want %#x", got, want)
	}
	tcp = &layers.TCP{FIN: true, PSH: true, URG: true, ECE: true}
	if got, want := tcpFlags(tcp), 0x69; got != want {
		t.Fatalf("tcpFlags = %#x, want %#x", got, want)
	}
	if got := tcpFlags(&layers.TCP{}); got != 0 {
		t.Fatalf("tcpFlags(none) = %#x, want 0", got)
	}
}
