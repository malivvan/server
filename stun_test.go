package server

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/malivvan/netmux"
	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5"
)

func TestSTUNResponse(t *testing.T) {
	srv := NewServer(":0")
	srv.STUN = &STUNConfig{}

	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4444}

	resp, ok := srv.stunResponse(req.Raw, src)
	if !ok {
		t.Fatal("stunResponse() returned ok = false for a Binding request")
	}

	msg := &stun.Message{Raw: resp}
	if err := msg.Decode(); err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	if msg.Type != stun.BindingSuccess {
		t.Fatalf("response type = %v, want BindingSuccess", msg.Type)
	}
	if msg.TransactionID != req.TransactionID {
		t.Fatal("response transaction id mismatch")
	}
	var xor stun.XORMappedAddress
	if err := xor.GetFrom(msg); err != nil {
		t.Fatalf("XOR-MAPPED-ADDRESS: %v", err)
	}
	if xor.IP.String() != "192.0.2.7" || xor.Port != 4444 {
		t.Fatalf("XOR-MAPPED-ADDRESS = %v:%d, want 192.0.2.7:4444", xor.IP, xor.Port)
	}

	// Non-STUN input gets no response.
	if _, ok := srv.stunResponse([]byte{0x00, 0x01, 0x00, 0x00, 'n', 'o', 'p', 'e'}, src); ok {
		t.Fatal("stunResponse() answered a non-STUN packet")
	}

	// Responses from peers get no response.
	success := stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess)
	if _, ok := srv.stunResponse(success.Raw, src); ok {
		t.Fatal("stunResponse() answered a Binding success response")
	}

	// Unknown request methods get 400.
	allocate := stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.NewType(stun.MethodAllocate, stun.ClassRequest))
	errResp, ok := srv.stunResponse(allocate.Raw, src)
	if !ok {
		t.Fatal("stunResponse() returned ok = false for an unknown method")
	}
	errMsg := &stun.Message{Raw: errResp}
	if err := errMsg.Decode(); err != nil {
		t.Fatalf("Decode 400 response: %v", err)
	}
	if errMsg.Type.Class != stun.ClassErrorResponse {
		t.Fatalf("response class = %v, want error", errMsg.Type.Class)
	}
}

func TestSTUNResponseAuth(t *testing.T) {
	const (
		realm    = "test.realm"
		username = "user"
		password = "pass"
	)
	srv := NewServer(":0")
	srv.STUN = &STUNConfig{
		Realm: realm,
		AuthHandler: func(u, r string, _ net.Addr) ([]byte, bool) {
			if u == username && r == realm {
				return turn.GenerateAuthKey(username, realm, password), true
			}
			return nil, false
		},
	}
	src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4444}

	// Unauthenticated Binding is rejected with 401 + REALM + NONCE.
	plain := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	resp, ok := srv.stunResponse(plain.Raw, src)
	if !ok {
		t.Fatal("stunResponse() returned ok = false for a rejected request")
	}
	errMsg := &stun.Message{Raw: resp}
	if err := errMsg.Decode(); err != nil {
		t.Fatalf("Decode 401 response: %v", err)
	}
	if errMsg.Type.Class != stun.ClassErrorResponse {
		t.Fatalf("response class = %v, want error", errMsg.Type.Class)
	}
	var code stun.ErrorCodeAttribute
	if err := code.GetFrom(errMsg); err != nil || code.Code != stun.CodeUnauthorized {
		t.Fatalf("error code = %v (%v), want 401", code.Code, err)
	}

	// An integrity-protected Binding succeeds and the response carries
	// MESSAGE-INTEGRITY with the same key.
	key := turn.GenerateAuthKey(username, realm, password)
	authReq := stun.MustBuild(
		stun.TransactionID,
		stun.BindingRequest,
		stun.NewUsername(username),
		stun.NewRealm(realm),
		stun.NewNonce("0123456789abcdef"),
		stun.MessageIntegrity(key),
		stun.Fingerprint,
	)
	resp, ok = srv.stunResponse(authReq.Raw, src)
	if !ok {
		t.Fatal("stunResponse() rejected an authenticated Binding request")
	}
	msg := &stun.Message{Raw: resp}
	if err := msg.Decode(); err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	if msg.Type != stun.BindingSuccess {
		t.Fatalf("response type = %v, want BindingSuccess", msg.Type)
	}
	if err := stun.MessageIntegrity(key).Check(msg); err != nil {
		t.Fatalf("response MESSAGE-INTEGRITY check failed: %v", err)
	}

	// A wrong key is rejected.
	badReq := stun.MustBuild(
		stun.TransactionID,
		stun.BindingRequest,
		stun.NewUsername(username),
		stun.NewRealm(realm),
		stun.NewNonce("0123456789abcdef"),
		stun.MessageIntegrity(turn.GenerateAuthKey(username, realm, "wrong")),
		stun.Fingerprint,
	)
	resp, ok = srv.stunResponse(badReq.Raw, src)
	if !ok {
		t.Fatal("stunResponse() returned ok = false for a rejected request")
	}
	errMsg = &stun.Message{Raw: resp}
	if err := errMsg.Decode(); err != nil {
		t.Fatalf("Decode response: %v", err)
	}
	if errMsg.Type.Class != stun.ClassErrorResponse {
		t.Fatalf("response class = %v, want error", errMsg.Type.Class)
	}
}

// TestServeSTUNTCP verifies STUN over TCP framing end to end: a Binding
// request on a real TCP connection is answered with one length-delimited
// STUN message.
func TestServeSTUNTCP(t *testing.T) {
	srv := NewServer(":0")
	srv.STUN = &STUNConfig{}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				srv.serveSTUNConn(conn)
			}()
		}
	}()

	clientConn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, err := clientConn.Write(req.Raw); err != nil {
		t.Fatal(err)
	}

	// The response is one full STUN message (20-byte header + length).
	resp := make([]byte, stunHeaderSize)
	if _, err := readFullDeadline(t, clientConn, resp); err != nil {
		t.Fatalf("read response header: %v", err)
	}
	if !isSTUNMessage(resp) {
		t.Fatal("response is not STUN-formatted")
	}
	msgLen := int(binary.BigEndian.Uint16(resp[2:4]))
	body := make([]byte, msgLen)
	if _, err := readFullDeadline(t, clientConn, body); err != nil {
		t.Fatalf("read response body: %v", err)
	}
	msg := &stun.Message{Raw: append(resp, body...)}
	if err := msg.Decode(); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if msg.Type != stun.BindingSuccess {
		t.Fatalf("response type = %v, want BindingSuccess", msg.Type)
	}
}

// readFullDeadline reads exactly len(p) bytes or fails the helper.
func readFullDeadline(t *testing.T, conn net.Conn, p []byte) (int, error) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, err
	}
	total := 0
	for total < len(p) {
		n, err := conn.Read(p[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// TestServeSTUNUDP runs the UDP STUN serve loop against a real mux and
// verifies that a Binding request gets answered end to end.
func TestServeSTUNUDP(t *testing.T) {
	base, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()

	srv := NewServer(":0")
	srv.STUN = &STUNConfig{}

	mux := netmux.NewPacketConnMux(base)
	stunConn := mux.Match(stunPacketMatcher(false))
	_ = mux.Match(netmux.AnyPacket())
	go mux.Serve()
	go srv.serveSTUN(stunConn)

	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, err := client.WriteTo(req.Raw, base.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read STUN response: %v", err)
	}
	msg := &stun.Message{Raw: buf[:n]}
	if err := msg.Decode(); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if msg.Type != stun.BindingSuccess {
		t.Fatalf("response type = %v, want BindingSuccess", msg.Type)
	}
	var xor stun.XORMappedAddress
	if err := xor.GetFrom(msg); err != nil {
		t.Fatalf("XOR-MAPPED-ADDRESS: %v", err)
	}
	if xor.Port == 0 || xor.IP == nil {
		t.Fatalf("XOR-MAPPED-ADDRESS = %v:%d, want the client address", xor.IP, xor.Port)
	}
}

// TestSTUNConnBufioReplay guards against matcher/replay regressions: the
// netmux conn matcher must see the same bytes the STUN server later reads.
func TestSTUNConnBufioReplay(t *testing.T) {
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	reader := &sliceReader{pkt: req.Raw}
	if !stunTCPMatcher(false)(reader, nil) {
		t.Fatal("stunTCPMatcher rejected a Binding request")
	}
	if reader.off != stunHeaderSize {
		t.Fatalf("matcher consumed %d bytes, want %d", reader.off, stunHeaderSize)
	}
}
