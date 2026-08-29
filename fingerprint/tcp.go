package fingerprint

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/malivvan/gopacket"
	"github.com/malivvan/gopacket/layers"
	"github.com/malivvan/gopacket/pcap"
)

// TCP packet capture variables
var (
	snapshotLen int32         = 1024
	promiscuous bool          = false
	timeout     time.Duration = 1 * time.Millisecond
)

// parseIP extracts the IP-layer details from a captured packet, handling both
// IPv4 and IPv6. Returns nil when the packet carries neither.
func parseIP(packet gopacket.Packet) *IPDetails {
	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip := ipLayer.(*layers.IPv4)
		hdrLen := int(ip.IHL) * 4
		return &IPDetails{
			DF:          boolToInt(ip.Flags&layers.IPv4DontFragment != 0),
			HDRLength:   hdrLen,
			ID:          int(ip.Id),
			MF:          boolToInt(ip.Flags&layers.IPv4MoreFragments != 0),
			NXT:         int(ip.Protocol),
			OFF:         int(ip.FragOffset),
			PLEN:        int(ip.Length) - hdrLen,
			Protocol:    int(ip.Protocol),
			RF:          boolToInt(ip.Flags&layers.IPv4EvilBit != 0), // the reserved flag, RFC 3514
			TOS:         int(ip.TOS),
			TotalLength: int(ip.Length),
			TTL:         int(ip.TTL),
			IPVersion:   4,
			DstIp:       ip.DstIP.String(),
			SrcIP:       ip.SrcIP.String(),
		}
	}
	if ipLayer := packet.Layer(layers.LayerTypeIPv6); ipLayer != nil {
		ip := ipLayer.(*layers.IPv6)
		return &IPDetails{
			DstIp:     ip.DstIP.String(),
			SrcIP:     ip.SrcIP.String(),
			TTL:       int(ip.HopLimit),
			IPVersion: 6,
			NXT:       int(ip.NextHeader),
			PLEN:      int(ip.Length),
		}
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SniffTCP passively captures TCP packets destined for tlsPort on the given
// network device and stores their IP/TCP fingerprints in fingerprints, keyed
// by "sourceIP:sourcePort".
//
// The capture loop runs until the device handle fails or stop is closed (the
// handle is then closed, unblocking the read loop). OpenLive errors are
// returned to the caller.
func SniffTCP(device string, tlsPort int, fingerprints *sync.Map, stop <-chan struct{}) error {
	handle, err := pcap.OpenLive(device, snapshotLen, promiscuous, timeout)
	if err != nil {
		return fmt.Errorf("tcp sniff: open device %s: %w", device, err)
	}

	// Closing the handle from another goroutine unblocks the packet loop;
	// after that the deferred close is a no-op for the handle's resources.
	defer handle.Close()
	go func() {
		<-stop
		handle.Close()
	}()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			ip := parseIP(packet)
			tcp := tcpLayer.(*layers.TCP)
			// Capture the client's initial SYN: it is the packet that carries
			// the TCP fingerprint signals (MSS, window scale, SACK-permitted,
			// timestamps).
			if ip == nil || !tcp.SYN || tcp.ACK || int(tcp.DstPort) != tlsPort {
				continue
			}

			pack := TCPIPDetails{
				CapLen:    packet.Metadata().CaptureLength,
				DstPort:   int(tcp.DstPort),
				SrcPort:   int(tcp.SrcPort),
				HeaderLen: int(tcp.DataOffset) * 4,
				TS:        []int{int(packet.Metadata().Timestamp.UnixNano())},
				IP:        *ip,
				TCP: TCPDetails{
					Ack:                int(tcp.Ack),
					Checksum:           int(tcp.Checksum),
					Flags:              tcpFlags(tcp),
					HeaderLength:       int(tcp.DataOffset) * 4,
					MSS:                tcpMSS(tcp.Options),
					OFF:                int(tcp.DataOffset),
					Options:            parseTCPOptions(tcp.Options),
					OptionsOrder:       parseTCPOptionsOrder(tcp.Options),
					Seq:                int(tcp.Seq),
					Timestamp:          tcpTimestamp(tcp.Options),
					TimestampEchoReply: tcpTimestampEchoReply(tcp.Options),
					URP:                int(tcp.Urgent),
					Window:             int(tcp.Window),
				},
			}
			src := net.JoinHostPort(pack.IP.SrcIP, strconv.Itoa(pack.SrcPort))
			fingerprints.Store(src, pack)
		}
	}
	return nil
}

// tcpFlags packs the TCP header flag bits into an integer.
func tcpFlags(tcp *layers.TCP) int {
	f := 0
	if tcp.FIN {
		f |= 0x01
	}
	if tcp.SYN {
		f |= 0x02
	}
	if tcp.RST {
		f |= 0x04
	}
	if tcp.PSH {
		f |= 0x08
	}
	if tcp.ACK {
		f |= 0x10
	}
	if tcp.URG {
		f |= 0x20
	}
	if tcp.ECE {
		f |= 0x40
	}
	if tcp.CWR {
		f |= 0x80
	}
	if tcp.NS {
		f |= 0x100
	}
	return f
}

// tcpOptionNames maps TCP option kinds to their canonical names.
var tcpOptionNames = map[layers.TCPOptionKind]string{
	layers.TCPOptionKindEndList:       "EndList",
	layers.TCPOptionKindNop:           "Nop",
	layers.TCPOptionKindMSS:           "MSS",
	layers.TCPOptionKindWindowScale:   "WindowScale",
	layers.TCPOptionKindSACKPermitted: "SACKPermitted",
	layers.TCPOptionKindSACK:          "SACK",
	layers.TCPOptionKindTimestamps:    "Timestamps",
}

// parseTCPOptions returns a comma-separated list of the option names present
// in the TCP header, in wire order.
func parseTCPOptions(options []layers.TCPOption) string {
	names := make([]string, 0, len(options))
	for _, o := range options {
		if name, ok := tcpOptionNames[o.OptionType]; ok {
			names = append(names, name)
		} else {
			names = append(names, fmt.Sprintf("Unknown(%d)", o.OptionType))
		}
	}
	return strings.Join(names, ",")
}

// parseTCPOptionsOrder returns a comma-separated list of the option kind
// numbers present in the TCP header, in wire order.
func parseTCPOptionsOrder(options []layers.TCPOption) string {
	order := make([]string, 0, len(options))
	for _, o := range options {
		order = append(order, strconv.Itoa(int(o.OptionType)))
	}
	return strings.Join(order, ",")
}

// tcpMSS returns the Maximum Segment Size advertised in the TCP options, or 0.
func tcpMSS(options []layers.TCPOption) int {
	for _, o := range options {
		if o.OptionType == layers.TCPOptionKindMSS && len(o.OptionData) >= 2 {
			return int(o.OptionData[0])<<8 | int(o.OptionData[1])
		}
	}
	return 0
}

// tcpTimestamp returns the timestamp value from the Timestamps option, or 0.
func tcpTimestamp(options []layers.TCPOption) int {
	for _, o := range options {
		if o.OptionType == layers.TCPOptionKindTimestamps && len(o.OptionData) >= 4 {
			return int(o.OptionData[0])<<24 | int(o.OptionData[1])<<16 | int(o.OptionData[2])<<8 | int(o.OptionData[3])
		}
	}
	return 0
}

// tcpTimestampEchoReply returns the timestamp echo reply value from the
// Timestamps option, or 0.
func tcpTimestampEchoReply(options []layers.TCPOption) int {
	for _, o := range options {
		if o.OptionType == layers.TCPOptionKindTimestamps && len(o.OptionData) >= 8 {
			return int(o.OptionData[4])<<24 | int(o.OptionData[5])<<16 | int(o.OptionData[6])<<8 | int(o.OptionData[7])
		}
	}
	return 0
}
