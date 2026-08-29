package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/server"
)

// signalMsg is the JSON message exchanged over the WebSocket signaling
// channel. offer/answer/candidate messages are relayed to the peer named in
// To; welcome/peers messages are produced by the hub itself; error messages
// are sent back to a peer whose To target does not exist.
type signalMsg struct {
	Type   string   `json:"type"` // welcome | peers | offer | answer | candidate | error
	ID     string   `json:"id,omitempty"`
	From   string   `json:"from,omitempty"`
	To     string   `json:"to,omitempty"`
	Peers  []string `json:"peers,omitempty"`
	SDP    string   `json:"sdp,omitempty"`
	SDPTyp int      `json:"sdpType,omitempty"` // pion SDPType values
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

// ServeHTTP upgrades the connection to WebSocket and runs the signaling loop.
func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		log.Printf("signaling: websocket accept: %v", err)
		return
	}
	p := &peer{id: randomID(), conn: conn}
	h.add(p)
	defer func() {
		h.remove(p)
		_ = p.conn.CloseNow()
	}()

	log.Printf("signaling: peer %s connected", p.id)
	if err := p.writeJSON(signalMsg{
		Type:       "welcome",
		ID:         p.id,
		Peers:      h.idsExcept(p.id),
		ICEServers: h.ice,
	}); err != nil {
		return
	}
	h.broadcast(signalMsg{Type: "peers", Peers: h.ids()}, "")

	for {
		typ, data, err := conn.Read(context.Background())
		if err != nil {
			log.Printf("signaling: peer %s: %v", p.id, err)
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var msg signalMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			log.Printf("signaling: peer %s: bad message: %v", p.id, err)
			continue
		}
		msg.From = p.id
		switch msg.Type {
		case "offer", "answer", "candidate":
			target := h.get(msg.To)
			if target == nil {
				log.Printf("signaling: peer %s: unknown target %q", p.id, msg.To)
				// Tell the sender why nothing happened instead of
				// dropping the message silently.
				_ = p.writeJSON(signalMsg{Type: "error", Error: "unknown peer " + msg.To})
				continue
			}
			if err := target.writeJSON(msg); err != nil {
				log.Printf("signaling: write to %s: %v", target.id, err)
				h.remove(target)
			}
		}
	}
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
	h.add(p)
	defer func() {
		h.remove(p)
		_ = p.conn.CloseNow()
	}()

	if err := p.writeJSON(signalMsg{
		Type:       "welcome",
		ID:         p.id,
		Peers:      h.idsExcept(p.id),
		ICEServers: h.ice,
	}); err != nil {
		return
	}
	h.broadcast(signalMsg{Type: "peers", Peers: h.ids()}, "")

	for {
		typ, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var msg signalMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		msg.From = p.id
		switch msg.Type {
		case "offer", "answer", "candidate":
			target := h.get(msg.To)
			if target == nil {
				// Tell the sender why nothing happened instead of
				// dropping the message silently.
				_ = p.writeJSON(signalMsg{Type: "error", Error: "unknown peer " + msg.To})
				continue
			}
			if err := target.writeJSON(msg); err != nil {
				h.remove(target)
			}
		}
	}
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
	h.broadcast(signalMsg{Type: "peers", Peers: h.ids()}, "")
}

func (h *hub) get(id string) *peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.peers[id]
}

func (h *hub) ids() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]string, 0, len(h.peers))
	for id := range h.peers {
		ids = append(ids, id)
	}
	return ids
}

func (h *hub) idsExcept(except string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]string, 0, len(h.peers))
	for id := range h.peers {
		if id != except {
			ids = append(ids, id)
		}
	}
	return ids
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

// wasmDir returns the absolute path of the wasm/ directory next to this file.
func wasmDir() string {
	_, filename, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(filename), "wasm")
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
