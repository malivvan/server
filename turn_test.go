package server

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
)

func TestIsSTUNMessage(t *testing.T) {
	binding := stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw

	tests := []struct {
		name   string
		packet []byte
		isSTUN bool
	}{
		{"binding request", binding, true},
		{"too short", binding[:19], false},
		{"quic-like first byte", []byte{0xC0, 0x00, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, false},
		{"bad cookie", []byte{0x00, 0x01, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSTUNMessage(tt.packet); got != tt.isSTUN {
				t.Fatalf("isSTUNMessage() = %v, want %v", got, tt.isSTUN)
			}
		})
	}
}

func TestIsTurnChannelData(t *testing.T) {
	channelData := make([]byte, 7)
	binary.BigEndian.PutUint16(channelData[0:2], 0x4000)
	binary.BigEndian.PutUint16(channelData[2:4], 3)
	channelData[4] = 'f'
	channelData[5] = 'o'
	channelData[6] = 'o'

	quicShort := make([]byte, 20)
	quicShort[0] = 0x50
	// bytes 2:4 are DCID bytes; make sure they don't equal len-4 == 16.
	binary.BigEndian.PutUint16(quicShort[2:4], 0x1234)

	if !isTurnChannelData(channelData) {
		t.Fatal("isTurnChannelData() = false for a valid ChannelData message")
	}
	if isTurnChannelData(channelData[:5]) {
		t.Fatal("isTurnChannelData() = true for a truncated ChannelData message")
	}
	if isTurnChannelData(quicShort) {
		t.Fatal("isTurnChannelData() = true for a QUIC short-header packet")
	}

	// pion (and RFC 5766 §11.5) pads ChannelData to a 4-byte boundary
	// without reflecting the padding in the length field: 6 bytes of data
	// produce a 12-byte datagram with length field 6.
	padded := make([]byte, 12)
	binary.BigEndian.PutUint16(padded[0:2], 0x4000)
	binary.BigEndian.PutUint16(padded[2:4], 6)
	if !isTurnChannelData(padded) {
		t.Fatal("isTurnChannelData() = false for a padded ChannelData message")
	}
	// More than three bytes of trailing padding is not a ChannelData shape.
	overPadded := append(append([]byte(nil), padded...), 0, 0, 0)
	if isTurnChannelData(overPadded) {
		t.Fatal("isTurnChannelData() = true for more than 3 bytes of padding")
	}

	// The length field is what separates the two shapes: a QUIC
	// short-header packet whose DCID happens to encode len-4 would be
	// ambiguous, but a real ChannelData always satisfies it.
	lengthCoincidence := make([]byte, 20)
	lengthCoincidence[0] = 0x50
	binary.BigEndian.PutUint16(lengthCoincidence[2:4], 16)
	if !isTurnChannelData(lengthCoincidence) {
		t.Fatal("isTurnChannelData() = false for the ambiguous ChannelData shape")
	}
}

func TestPacketMatchers(t *testing.T) {
	binding := stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw
	allocate := stun.MustBuild(stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest)).Raw
	channelData := make([]byte, 6)
	binary.BigEndian.PutUint16(channelData[0:2], 0x4001)
	binary.BigEndian.PutUint16(channelData[2:4], 2)
	quicInitial := make([]byte, 32)
	quicInitial[0] = 0xC0
	quicShort := make([]byte, 20)
	quicShort[0] = 0x50
	binary.BigEndian.PutUint16(quicShort[2:4], 0x1234)

	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}

	stunM := stunPacketMatcher(true)
	stunOnlyM := stunPacketMatcher(false)
	turnM := turnPacketMatcher(true)
	turnOnlyM := turnPacketMatcher(false)
	quicNoTurn := quicPacketMatcher(false)
	quicWithTurn := quicPacketMatcher(true)

	checks := []struct {
		name string
		pkt  []byte
		m    func([]byte, net.Addr) bool
		want bool
	}{
		{"binding to stun", binding, stunM, true},
		{"allocate to stun", allocate, stunM, false},
		{"channeldata to stun", channelData, stunM, false},
		{"quic initial to stun", quicInitial, stunM, false},
		{"binding to stun (turn disabled)", binding, stunOnlyM, true},
		{"allocate to stun (turn disabled)", allocate, stunOnlyM, true},
		{"binding to turn (stun enabled)", binding, turnM, false},
		{"allocate to turn (stun enabled)", allocate, turnM, true},
		{"channeldata to turn (stun enabled)", channelData, turnM, true},
		{"quic short to turn (stun enabled)", quicShort, turnM, false},
		{"binding to turn (stun disabled)", binding, turnOnlyM, true},
		{"allocate to turn (stun disabled)", allocate, turnOnlyM, true},
		{"quic initial to quic matcher", quicInitial, quicNoTurn, true},
		{"quic short to quic matcher", quicShort, quicNoTurn, true},
		{"channeldata to quic matcher without turn", channelData, quicNoTurn, true},
		{"channeldata to quic matcher with turn", channelData, quicWithTurn, false},
		{"quic short to quic matcher with turn", quicShort, quicWithTurn, true},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if got := c.m(c.pkt, addr); got != c.want {
				t.Fatalf("matcher() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestTCPMatchers(t *testing.T) {
	binding := stun.MustBuild(stun.TransactionID, stun.BindingRequest).Raw
	allocate := stun.MustBuild(stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest)).Raw

	stunM := stunTCPMatcher(true)
	turnM := turnTCPMatcher(true)
	turnOnlyM := turnTCPMatcher(false)

	tests := []struct {
		name string
		m    func(io.Reader, net.Addr) bool
		pkt  []byte
		want bool
	}{
		{"binding to stun tcp", stunM, binding, true},
		{"allocate to stun tcp", stunM, allocate, false},
		{"allocate to turn tcp", turnM, allocate, true},
		{"binding to turn tcp (stun enabled)", turnM, binding, false},
		{"binding to turn tcp (stun disabled)", turnOnlyM, binding, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.m(&sliceReader{pkt: tt.pkt}, nil); got != tt.want {
				t.Fatalf("matcher() = %v, want %v", got, tt.want)
			}
		})
	}
}

// sliceReader is an io.Reader over a byte slice.
type sliceReader struct {
	pkt []byte
	off int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.off >= len(r.pkt) {
		return 0, io.EOF
	}
	n := copy(p, r.pkt[r.off:])
	r.off += n
	return n, nil
}

// testTurnConfig returns a TURN config with a fixed user and a 127.0.0.1
// relay for integration tests.
func testTurnConfig() *TURNConfig {
	return &TURNConfig{
		ServerConfig: turn.ServerConfig{

			Realm: "test.realm",
			AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
				if ra.Username == "user" {
					return ra.Username, turn.GenerateAuthKey("user", "test.realm", "pass"), true
				}
				return "", nil, false
			},
		},
		RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
			RelayAddress: net.IPv4(127, 0, 0, 1),
			Address:      "127.0.0.1",
		},
	}
}

// TestTurnSTUNUDP runs a Server with TURN + STUN on one UDP socket and drives
// it with the pion TURN client: Binding requests must be answered (STUN),
// Allocate must succeed (TURN) and relayed data must flow both ways
// (SendIndication and ChannelData).
func TestTurnSTUNUDP(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.TURN = testTurnConfig()
	srv.STUN = &STUNConfig{}
	if err := srv.Shake(); err != nil {
		t.Fatalf("Shake: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	serverAddr := srv.PacketConn.LocalAddr().String()
	udpServerAddr, err := net.ResolveUDPAddr("udp4", serverAddr)
	if err != nil {
		t.Fatal(err)
	}

	// Peer that receives relayed traffic.
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	clientConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: serverAddr,
		TURNServerAddr: serverAddr,
		Username:       "user",
		Password:       "pass",
		Realm:          "test.realm",
		Conn:           clientConn,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		t.Fatal(err)
	}

	// STUN: Binding must be answered with our mapped address.
	mapped, err := client.SendBindingRequest()
	if err != nil {
		t.Fatalf("SendBindingRequest: %v", err)
	}
	if mapped.String() != udpServerAddr.String() && mapped.String() != clientConn.LocalAddr().String() {
		// The mapped address equals the client's own address on loopback.
		t.Fatalf("unexpected mapped address %q", mapped)
	}

	// TURN: allocate and relay data.
	relay, err := client.Allocate()
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer relay.Close()

	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	// First write goes through SendIndication. The pion client sends the
	// indication immediately after starting the CreatePermission
	// transaction and tolerates losing this first datagram, so retry until
	// the permission is installed and the peer receives it.
	if err := writeUntilRead(t, relay, peer, []byte("ping-1"), peerAddr); err != nil {
		t.Fatalf("relay WriteTo (SendIndication): %v", err)
	}

	// The peer replies; the reply arrives on the relay conn with the peer
	// address.
	if _, err := peer.WriteTo([]byte("pong-1"), relay.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := readFromRelay(relay, "pong-1", peerAddr); err != nil {
		t.Fatal(err)
	}

	// By now the channel binding established by the first write is ready,
	// so this write goes through a ChannelData message — which exercises
	// the QUIC/ChannelData demux split. The write is repeated because the
	// client falls back to SendIndication until the binding is confirmed.
	time.Sleep(100 * time.Millisecond)
	if err := writeUntilRead(t, relay, peer, []byte("ping-2"), peerAddr); err != nil {
		t.Fatalf("relay WriteTo (ChannelData): %v", err)
	}
}

// writeUntilRead writes payload to addr through relay until the peer
// receives it (or the deadline passes): the TURN client may race permission
// and channel-binding establishment with the first datagrams.
func writeUntilRead(t *testing.T, relay, peer net.PacketConn, payload []byte, addr net.Addr) error {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		if _, err := relay.WriteTo(payload, addr); err != nil {
			return err
		}
		if err := peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
			return err
		}
		n, _, err := peer.ReadFrom(buf)
		if err == nil && string(buf[:n]) == string(payload) {
			return nil
		}
	}
	return fmt.Errorf("peer never received %q", payload)
}

func readFromRelay(relay net.PacketConn, want string, from net.Addr) error {
	if err := relay.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, addr, err := relay.ReadFrom(buf)
	if err != nil {
		return err
	}
	if got := string(buf[:n]); got != want {
		return fmt.Errorf("got payload %q, want %q", got, want)
	}
	if addr.String() != from.String() {
		return fmt.Errorf("got reply from %v, want %v", addr, from)
	}
	return nil
}

// TestTurnSTUNTCP runs the TCP side only: the first bytes of a connection
// route it to the TURN listener (RFC 6062), where Allocate succeeds and a
// Binding request on the same connection is answered.
func TestTurnSTUNTCP(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.TURN = testTurnConfig()
	srv.STUN = &STUNConfig{}
	if err := srv.Shake(); err != nil {
		t.Fatalf("Shake: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	serverAddr := srv.Listener.Addr().String()

	conn, err := net.Dial("tcp4", serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: serverAddr,
		TURNServerAddr: serverAddr,
		Username:       "user",
		Password:       "pass",
		Realm:          "test.realm",
		Conn:           turn.NewSTUNConn(conn),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		t.Fatal(err)
	}

	// The Allocate request must be the first message so the netmux conn
	// matcher routes the connection to the TURN listener.
	relay, err := client.AllocateTCP()
	if err != nil {
		t.Fatalf("AllocateTCP: %v", err)
	}
	defer relay.Close()

	// Binding on the same (already routed) connection is answered by the
	// TURN server itself.
	if _, err := client.SendBindingRequest(); err != nil {
		t.Fatalf("SendBindingRequest: %v", err)
	}
}

// TestTurnRelayAddressDerivation checks the default RelayAddressGenerator:
// a concrete IP in Addr is used, a wildcard Addr without a configured
// generator fails.
func TestTurnRelayAddressDerivation(t *testing.T) {
	srv := NewServer("127.0.0.1:0")
	srv.TURN = &TURNConfig{
		ServerConfig: turn.ServerConfig{Realm: "test.realm"},
	}
	rag, err := srv.turnRelayAddressGenerator(nil)
	if err != nil {
		t.Fatalf("turnRelayAddressGenerator: %v", err)
	}
	static, ok := rag.(*turn.RelayAddressGeneratorStatic)
	if !ok {
		t.Fatalf("generator type = %T, want *turn.RelayAddressGeneratorStatic", rag)
	}
	if static.RelayAddress.String() != "127.0.0.1" {
		t.Fatalf("relay address = %v, want 127.0.0.1", static.RelayAddress)
	}

	srv = NewServer(":0")
	srv.TURN = &TURNConfig{ServerConfig: turn.ServerConfig{Realm: "test.realm"}}
	if _, err := srv.turnRelayAddressGenerator(nil); err == nil {
		t.Fatal("turnRelayAddressGenerator() = nil error for wildcard Addr without a generator")
	}
}
