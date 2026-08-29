package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/malivvan/netmux"
	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
)

// TURNConfig configures the built-in TURN (RFC 5766) server. A non-nil
// TURN field on Server starts the TURN server on the server's UDP and TCP
// sockets, demultiplexed from QUIC (UDP) and TLS (TCP) traffic.
//
// The embedded turn.ServerConfig carries the server-wide settings (Realm,
// AuthHandler, timeouts, ...) and may carry additional PacketConnConfigs /
// ListenerConfigs for extra sockets the caller manages itself; the Server
// appends its own entries for the multiplexed sockets. Connectors passed
// through the embedded config are closed when the Server shuts down.
type TURNConfig struct {
	turn.ServerConfig

	// RelayAddressGenerator generates relay addresses for the sockets the
	// Server multiplexes itself. When nil, the first generator found in the
	// embedded ServerConfig is reused, then a static generator derived from
	// a concrete IP in Addr or on the bound socket. When none of those
	// provide a relay IP, Shake fails.
	RelayAddressGenerator turn.RelayAddressGenerator

	// PermissionHandler is used for the sockets the Server multiplexes
	// itself. Defaults to turn.DefaultPermissionHandler when nil.
	PermissionHandler turn.PermissionHandler
}

// stunHeaderSize is the fixed STUN message header size (RFC 5389 §6).
const stunHeaderSize = 20

// stunMagicCookie is the fixed value at bytes 4-8 of every STUN message
// (RFC 5389 §6).
const stunMagicCookie = 0x2112A442

// isSTUNMessage reports whether b is a STUN-formatted message (RFC 5389 §6):
// the top two bits of the first byte are 00 and the magic cookie sits at
// bytes 4-8.
func isSTUNMessage(b []byte) bool {
	if len(b) < stunHeaderSize {
		return false
	}
	if b[0]&0xC0 != 0 {
		return false
	}
	return binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie
}

// isTurnChannelData reports whether b is a TURN ChannelData message
// (RFC 5766 §11.4): the top two bits of the first byte are 01 (channel
// numbers 0x4000-0x7FFF) and the length field fits the rest of the
// datagram. The length field counts only the data, so up to three bytes of
// 4-byte-alignment padding (added by pion and RFC 5766 §11.5) may trail it.
// This shape is what separates ChannelData from QUIC short-header packets,
// which share the same first-byte range: a QUIC packet would have to
// coincidentally encode "datagram length - 4..7" in its DCID bytes to be
// mistaken for ChannelData (~1/16384).
func isTurnChannelData(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0]&0xC0 != 0x40 {
		return false
	}
	l := int(binary.BigEndian.Uint16(b[2:4]))
	return l <= len(b)-4 && len(b)-4-l <= 3
}

// stunMessageType decodes the STUN message type (method + class) from the
// first two bytes of a STUN-formatted packet.
func stunMessageType(b []byte) stun.MessageType {
	var t stun.MessageType
	t.ReadValue(binary.BigEndian.Uint16(b[0:2]))
	return t
}

// stunPacketMatcher matches STUN requests destined for the built-in STUN
// responder. When TURN is enabled, only Binding requests are claimed (the
// TURN matcher takes the rest); otherwise every STUN-formatted request
// reaches the responder, which answers Binding and rejects unknown methods
// with 400. STUN requests carry the top two bits 00, so they never collide
// with QUIC packets (0x40 bit set).
func stunPacketMatcher(turnEnabled bool) netmux.PacketConnMatcher {
	return func(packet []byte, _ net.Addr) bool {
		if !isSTUNMessage(packet) {
			return false
		}
		t := stunMessageType(packet)
		if t.Class != stun.ClassRequest {
			return false
		}
		if turnEnabled {
			return t.Method == stun.MethodBinding
		}
		return true
	}
}

// turnPacketMatcher matches TURN packets: ChannelData messages plus every
// STUN-formatted message that the built-in STUN responder does not claim.
// When the STUN responder is disabled, Binding requests reach the TURN server
// too, which answers them itself.
func turnPacketMatcher(stunEnabled bool) netmux.PacketConnMatcher {
	return func(packet []byte, _ net.Addr) bool {
		if isTurnChannelData(packet) {
			return true
		}
		if !isSTUNMessage(packet) {
			return false
		}
		if !stunEnabled {
			return true
		}
		t := stunMessageType(packet)
		return !(t.Class == stun.ClassRequest && t.Method == stun.MethodBinding)
	}
}

// quicPacketMatcher matches QUIC packets (fixed bit 0x40 set, like
// netmux.PacketQUIC), except TURN ChannelData messages when TURN is enabled:
// ChannelData shares the short-header first-byte range and belongs to the
// TURN conn.
func quicPacketMatcher(excludeTurnChannelData bool) netmux.PacketConnMatcher {
	quicMatcher := netmux.PacketQUIC()
	return func(packet []byte, addr net.Addr) bool {
		if excludeTurnChannelData && isTurnChannelData(packet) {
			return false
		}
		return quicMatcher(packet, addr)
	}
}

// stunTCPMatcher matches TCP connections that start with a STUN request
// (STUN over TCP / RFC 8489 §4.3 framing). When TURN is enabled, only
// Binding requests are claimed; otherwise all STUN requests reach the
// responder.
func stunTCPMatcher(turnEnabled bool) netmux.ConnMatcher {
	return func(r io.Reader, _ net.Addr) bool {
		head := make([]byte, stunHeaderSize)
		if _, err := io.ReadFull(r, head); err != nil {
			return false
		}
		if !isSTUNMessage(head) {
			return false
		}
		t := stunMessageType(head)
		if t.Class != stun.ClassRequest {
			return false
		}
		if turnEnabled {
			return t.Method == stun.MethodBinding
		}
		return true
	}
}

// turnTCPMatcher matches TCP connections that start with a STUN-formatted
// TURN request (TURN over TCP, RFC 6062). When the STUN responder is
// disabled, Binding requests reach the TURN server too.
func turnTCPMatcher(stunEnabled bool) netmux.ConnMatcher {
	return func(r io.Reader, _ net.Addr) bool {
		head := make([]byte, stunHeaderSize)
		if _, err := io.ReadFull(r, head); err != nil {
			return false
		}
		if !isSTUNMessage(head) {
			return false
		}
		if !stunEnabled {
			return true
		}
		t := stunMessageType(head)
		return !(t.Class == stun.ClassRequest && t.Method == stun.MethodBinding)
	}
}

// turnRelayAddressGenerator returns the generator for the sockets the Server
// multiplexes itself: the explicitly configured one, then the first one
// found in the embedded ServerConfig, then a static generator derived from a
// concrete IP in Addr or on the bound packet conn.
func (srv *Server) turnRelayAddressGenerator(pc net.PacketConn) (turn.RelayAddressGenerator, error) {
	if srv.TURN.RelayAddressGenerator != nil {
		return srv.TURN.RelayAddressGenerator, nil
	}
	for _, c := range srv.TURN.PacketConnConfigs {
		if c.RelayAddressGenerator != nil {
			return c.RelayAddressGenerator, nil
		}
	}
	for _, c := range srv.TURN.ListenerConfigs {
		if c.RelayAddressGenerator != nil {
			return c.RelayAddressGenerator, nil
		}
	}

	ip := concreteHostIP(srv.Addr)
	if ip == nil && pc != nil {
		if a, ok := pc.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsUnspecified() {
			ip = a.IP
		}
	}
	if ip == nil {
		return nil, errors.New("server: TURN requires a RelayAddressGenerator: set TURN.RelayAddressGenerator or bind a concrete IP in Addr")
	}

	address := "0.0.0.0"
	if ip.To4() == nil {
		address = "::"
	}
	return &turn.RelayAddressGeneratorStatic{
		RelayAddress: ip,
		Address:      address,
	}, nil
}

// concreteHostIP returns the IP in an "ip:port" (or bare "ip") address, or
// nil when the host is empty, a name or a wildcard.
func concreteHostIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	return ip
}

// startTURNUDP builds the TURN server around the given multiplexed UDP
// packet conn and appends it to the list of TURN servers closed on shutdown.
// The caller must hold srv.mu.
func (srv *Server) startTURNUDP(pc net.PacketConn) error {
	rag, err := srv.turnRelayAddressGenerator(pc)
	if err != nil {
		return err
	}
	cfg := srv.TURN.ServerConfig
	cfg.PacketConnConfigs = append(append([]turn.PacketConnConfig(nil), cfg.PacketConnConfigs...), turn.PacketConnConfig{
		PacketConn:            pc,
		RelayAddressGenerator: rag,
		PermissionHandler:     srv.TURN.PermissionHandler,
	})
	ts, err := turn.NewServer(cfg)
	if err != nil {
		return fmt.Errorf("server: start TURN on udp: %w", err)
	}
	srv.turnServers = append(srv.turnServers, ts)
	return nil
}

// startTURNTCP builds the TURN server around the given multiplexed TCP
// listener and appends it to the list of TURN servers closed on shutdown.
// The caller must hold srv.mu.
func (srv *Server) startTURNTCP(ln net.Listener) error {
	rag, err := srv.turnRelayAddressGenerator(nil)
	if err != nil {
		return err
	}
	cfg := srv.TURN.ServerConfig
	cfg.ListenerConfigs = append(append([]turn.ListenerConfig(nil), cfg.ListenerConfigs...), turn.ListenerConfig{
		Listener:              ln,
		RelayAddressGenerator: rag,
		PermissionHandler:     srv.TURN.PermissionHandler,
	})
	ts, err := turn.NewServer(cfg)
	if err != nil {
		return fmt.Errorf("server: start TURN on tcp: %w", err)
	}
	srv.turnServers = append(srv.turnServers, ts)
	return nil
}
