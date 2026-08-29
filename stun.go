package server

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strconv"

	"github.com/malivvan/zero/log"
	"github.com/pion/stun/v3"
)

// STUNConfig configures the built-in STUN (RFC 5389) server. A non-nil STUN
// field on Server starts a Binding responder on the server's UDP and TCP
// sockets, demultiplexed from QUIC/TURN (UDP) and TLS/TURN (TCP) traffic.
// Responses carry an XOR-MAPPED-ADDRESS of the request source, which is what
// WebRTC ICE uses to gather server-reflexive candidates.
type STUNConfig struct {
	// Realm is advertised in 401 responses when AuthHandler is set.
	Realm string

	// AuthHandler, when set, authenticates Binding requests: requests
	// carrying USERNAME and MESSAGE-INTEGRITY are verified with the key it
	// returns (the turn.GenerateAuthKey format), and unauthenticated
	// requests are answered with 401. When nil, every Binding request is
	// answered, which is what plain ICE srflx candidate gathering expects.
	AuthHandler STUNAuthHandler
}

// STUNAuthHandler is called for authenticated STUN Binding requests and
// returns the credential key (turn.GenerateAuthKey(username, realm,
// password)) for the user, or ok == false to reject the request.
type STUNAuthHandler func(username string, realm string, srcAddr net.Addr) (key []byte, ok bool)

// serveSTUN answers STUN Binding requests arriving on the multiplexed UDP
// packet conn.
func (srv *Server) serveSTUN(pc net.PacketConn) error {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if srv.isDone() {
				return nil
			}
			return err
		}
		if resp, ok := srv.stunResponse(buf[:n], addr); ok {
			if _, err := pc.WriteTo(resp, addr); err != nil {
				log.Error().Str("remote", addr.String()).Err(err).Msg("Error writing STUN response")
			}
		}
	}
}

// serveSTUNTCP accepts TCP connections carrying STUN messages (STUN over
// TCP framing, RFC 8489 §4.3: each message is a 20-byte header followed by
// the length it declares) and answers Binding requests on them.
func (srv *Server) serveSTUNTCP(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if srv.isDone() {
				return nil
			}
			return err
		}
		srv.conns.Add(1)
		go func() {
			defer srv.conns.Done()
			defer conn.Close()
			srv.serveSTUNConn(conn)
		}()
	}
}

// serveSTUNConn reads length-delimited STUN messages from a TCP connection
// and answers Binding requests until the connection closes.
func (srv *Server) serveSTUNConn(conn net.Conn) {
	head := make([]byte, stunHeaderSize)
	for {
		if _, err := io.ReadFull(conn, head); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(head[2:4]))
		if msgLen > 64*1024 {
			return
		}
		msg := make([]byte, stunHeaderSize+msgLen)
		copy(msg, head)
		if _, err := io.ReadFull(conn, msg[stunHeaderSize:]); err != nil {
			return
		}
		if resp, ok := srv.stunResponse(msg, conn.RemoteAddr()); ok {
			if _, err := conn.Write(resp); err != nil {
				return
			}
		}
	}
}

// stunResponse handles one STUN message and returns the response payload, if
// any. ok is false when no response should be sent (non-STUN input or
// responses received from peers).
func (srv *Server) stunResponse(packet []byte, src net.Addr) (resp []byte, ok bool) {
	if !isSTUNMessage(packet) {
		return nil, false
	}
	msg := &stun.Message{Raw: append([]byte(nil), packet...)}
	if err := msg.Decode(); err != nil {
		return nil, false
	}
	if msg.Type.Class != stun.ClassRequest {
		return nil, false
	}
	if msg.Type.Method != stun.MethodBinding {
		// RFC 5389 §7.3.1: unknown comprehension-required method.
		return stun.MustBuild(
			stun.NewTransactionIDSetter(msg.TransactionID),
			stun.NewType(msg.Type.Method, stun.ClassErrorResponse),
			&stun.ErrorCodeAttribute{Code: stun.CodeBadRequest},
			stun.Fingerprint,
		).Raw, true
	}

	cfg := srv.STUN
	var integrity stun.MessageIntegrity
	if cfg != nil && cfg.AuthHandler != nil {
		key, ok := srv.stunAuthenticate(msg, cfg, src)
		if !ok {
			return srv.stunUnauthorized(msg, cfg), true
		}
		if key != nil {
			integrity = key
		}
	}

	ip, port := addrIPPort(src)
	if ip == nil {
		return nil, false
	}
	attrs := []stun.Setter{
		stun.NewTransactionIDSetter(msg.TransactionID),
		stun.BindingSuccess,
		&stun.XORMappedAddress{IP: ip, Port: port},
	}
	if integrity != nil {
		attrs = append(attrs, integrity)
	}
	attrs = append(attrs, stun.Fingerprint)
	return stun.MustBuild(attrs...).Raw, true
}

// stunAuthenticate verifies MESSAGE-INTEGRITY on a Binding request when an
// AuthHandler is configured. It returns the credential key when the request
// authenticated, nil when no credentials were present (plain Binding), and
// ok == false when credentials are present but invalid.
func (srv *Server) stunAuthenticate(msg *stun.Message, cfg *STUNConfig, src net.Addr) (key []byte, ok bool) {
	realm := cfg.Realm
	if realm == "" {
		realm = "stun"
	}
	if !msg.Contains(stun.AttrMessageIntegrity) {
		return nil, false // no credentials: reject when AuthHandler is set
	}
	usernameAttr := &stun.Username{}
	if err := usernameAttr.GetFrom(msg); err != nil {
		return nil, false
	}
	key, found := cfg.AuthHandler(usernameAttr.String(), realm, src)
	if !found {
		return nil, false
	}
	if err := stun.MessageIntegrity(key).Check(msg); err != nil {
		return nil, false
	}
	return key, true
}

// stunUnauthorized builds the 401 response for rejected Binding requests
// (RFC 5389 §10.2.2: REALM and NONCE are mandatory).
func (srv *Server) stunUnauthorized(msg *stun.Message, cfg *STUNConfig) []byte {
	realm := cfg.Realm
	if realm == "" {
		realm = "stun"
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		nonceBytes = []byte(msg.TransactionID[:])
	}
	return stun.MustBuild(
		stun.NewTransactionIDSetter(msg.TransactionID),
		stun.NewType(stun.MethodBinding, stun.ClassErrorResponse),
		&stun.ErrorCodeAttribute{Code: stun.CodeUnauthorized},
		stun.NewRealm(realm),
		stun.NewNonce(hex.EncodeToString(nonceBytes)),
		stun.Fingerprint,
	).Raw
}

// addrIPPort extracts the IP and port from a UDP/TCP address.
func addrIPPort(addr net.Addr) (net.IP, int) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP, a.Port
	case *net.TCPAddr:
		return a.IP, a.Port
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, 0
	}
	return net.ParseIP(host), port
}
