package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/server"
)

// signalMsg is the JSON message exchanged over the WebSocket signaling
// channel. join announces the display name; welcome/peers are produced by
// the hub; offer/answer/candidate messages are relayed to the peer named in
// To (with the sender's Name attached); error messages are sent back to a
// peer whose To target does not exist.
type signalMsg struct {
	Type   string     `json:"type"` // join | welcome | peers | offer | answer | candidate | error
	ID     string     `json:"id,omitempty"`
	Name   string     `json:"name,omitempty"`
	From   string     `json:"from,omitempty"`
	To     string     `json:"to,omitempty"`
	Peers  []peerInfo `json:"peers,omitempty"`
	SDP    string     `json:"sdp,omitempty"`
	SDPTyp int        `json:"sdpType,omitempty"` // pion SDPType values
	// Candidate carries a serialized ICECandidateInit (candidate,
	// sdpMid, sdpMLineIndex, usernameFragment).
	Candidate json.RawMessage `json:"candidate,omitempty"`

	// Error is a human-readable description attached to error messages.
	Error string `json:"error,omitempty"`

	// ICEServers is attached to the welcome message so the browser client
	// builds its RTCPeerConnection with the TURN/STUN endpoints the server
	// was started with.
	ICEServers []iceServer `json:"ice,omitempty"`
}

// peerInfo identifies a connected participant by its signaling ID and
// display name.
type peerInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// hub tracks the connected signaling peers and relays messages between them.
type hub struct {
	mu    sync.Mutex
	peers map[string]*peer

	// ICE endpoints announced to connecting clients.
	ice []iceServer
}

type peer struct {
	id   string
	name string
	conn *websocket.Conn
	mu   sync.Mutex // serializes writes on conn
}

func newHub(ice []iceServer) *hub {
	return &hub{peers: make(map[string]*peer), ice: ice}
}

func randomID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// sanitizeName returns a display name guaranteed to be non-empty and short
// enough for the UI.
func sanitizeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "guest"
	}
	if r := []rune(name); len(r) > 24 {
		name = string(r[:24])
	}
	return name
}

// runPeerLoop is the shared signaling loop for both the fork HTTP and the
// server.Server upgrade paths: it waits for the join message, registers the
// peer, then relays offer/answer/candidate messages.
func runPeerLoop(p *peer, h *hub, logf func(string, ...any)) {
	defer func() {
		h.remove(p)
		_ = p.conn.CloseNow()
	}()

	// The client announces its display name as the first message.
	for {
		typ, data, err := p.conn.Read(context.Background())
		if err != nil {
			logf("peer %s: %v", p.id, err)
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var msg signalMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			logf("peer %s: bad join message: %v", p.id, err)
			continue
		}
		if msg.Type != "join" {
			continue
		}
		p.name = sanitizeName(msg.Name)
		break
	}

	h.add(p)
	logf("peer %s (%s) joined", p.id, p.name)
	if err := p.writeJSON(signalMsg{
		Type:       "welcome",
		ID:         p.id,
		Name:       p.name,
		Peers:      h.infosExcept(p.id),
		ICEServers: h.ice,
	}); err != nil {
		return
	}
	h.broadcast(signalMsg{Type: "peers", Peers: h.infos()}, "")

	for {
		typ, data, err := p.conn.Read(context.Background())
		if err != nil {
			logf("peer %s: %v", p.id, err)
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var msg signalMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			logf("peer %s: bad message: %v", p.id, err)
			continue
		}
		msg.From = p.id
		msg.Name = p.name
		switch msg.Type {
		case "offer", "answer", "candidate":
			target := h.get(msg.To)
			if target == nil {
				logf("peer %s: unknown target %q", p.id, msg.To)
				// Tell the sender why nothing happened instead of
				// dropping the message silently.
				_ = p.writeJSON(signalMsg{Type: "error", Error: "unknown peer " + msg.To})
				continue
			}
			if err := target.writeJSON(msg); err != nil {
				logf("write to %s: %v", target.id, err)
				h.remove(target)
			}
		}
	}
}

// ServeHTTP upgrades the connection to WebSocket and runs the signaling loop.
func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		log.Printf("signaling: websocket accept: %v", err)
		return
	}
	p := &peer{id: randomID(), conn: conn}
	runPeerLoop(p, h, log.Printf)
}

// ServeServerHTTP is the server.Server flavor of ServeHTTP: it upgrades via
// ResponseWriter.UpgradeWebSocket (HTTP/1.1 connections) and runs the same
// loop.
func (h *hub) ServeServerHTTP(w server.ResponseWriter, r *server.Request) {
	conn, err := w.UpgradeWebSocket(&websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p := &peer{id: randomID(), conn: conn}
	runPeerLoop(p, h, func(format string, a ...any) {})
}

func (h *hub) add(p *peer) {
	h.mu.Lock()
	h.peers[p.id] = p
	h.mu.Unlock()
}

func (h *hub) remove(p *peer) {
	h.mu.Lock()
	if h.peers[p.id] == p {
		delete(h.peers, p.id)
	}
	h.mu.Unlock()
	h.broadcast(signalMsg{Type: "peers", Peers: h.infos()}, "")
}

func (h *hub) get(id string) *peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.peers[id]
}

func (h *hub) infos() []peerInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]peerInfo, 0, len(h.peers))
	for _, p := range h.peers {
		out = append(out, peerInfo{ID: p.id, Name: p.name})
	}
	return out
}

func (h *hub) infosExcept(except string) []peerInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]peerInfo, 0, len(h.peers))
	for id, p := range h.peers {
		if id != except {
			out = append(out, peerInfo{ID: p.id, Name: p.name})
		}
	}
	return out
}

func (h *hub) broadcast(msg signalMsg, except string) {
	for _, p := range h.peersSnapshot() {
		if p.id == except {
			continue
		}
		if err := p.writeJSON(msg); err != nil {
			h.remove(p)
		}
	}
}

func (h *hub) peersSnapshot() []*peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	ps := make([]*peer, 0, len(h.peers))
	for _, p := range h.peers {
		ps = append(ps, p)
	}
	return ps
}

func (p *peer) writeJSON(msg signalMsg) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn.Write(context.Background(), websocket.MessageText, data)
}

// iceServersFor builds the ICE server list announced to browser clients.
func iceServersFor(addr, turnIP, username, credential string) []iceServer {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = "localhost", "443"
	}
	if turnIP == "" {
		turnIP = host
	}
	if turnIP == "" {
		turnIP = "localhost"
	}
	base := net.JoinHostPort(turnIP, port)
	return []iceServer{
		{URLs: []string{"stun:" + base}},
		{
			URLs:       []string{"turn:" + base + "?transport=udp", "turn:" + base + "?transport=tcp"},
			Username:   username,
			Credential: credential,
		},
	}
}
