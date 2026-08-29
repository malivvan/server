//go:build js && wasm
// +build js,wasm

// Package main is the browser WebRTC client for the webrtc-chat example. It is
// compiled to WebAssembly (GOOS=js GOARCH=wasm) and driven from index.html:
// it connects to the WebSocket signaling server, builds one pion/webrtc
// PeerConnection per remote peer (backed by the browser's native WebRTC
// stack) and exchanges offers/answers/ICE candidates to form a full mesh of
// data channels. ICE candidate gathering goes through the TURN/STUN
// endpoints announced by the server in the welcome message.
//
// # A note on the JavaScript event loop
//
// The browser's RTCPeerConnection API is promise-based. On GOOS=js the Go
// runtime treats the browser event loop as an external actor: when the
// event-handler goroutine that received a DOM or WebSocket event blocks
// waiting for a JS promise (as pion's CreateOffer/CreateAnswer/
// SetLocalDescription/... do), the runtime can no longer return control to
// the event loop, the promise never settles, and the program dies with
// "all goroutines are asleep - deadlock!". All blocking SDP/ICE work must
// therefore run on a goroutine other than the event-handler goroutine.
package main

import (
	"encoding/json"
	"fmt"
	"html"
	"sync"
	"syscall/js"

	"github.com/pion/webrtc/v4"
)

// sigMsg mirrors the signaling protocol of the server.
type sigMsg struct {
	Type       string      `json:"type"` // welcome | peers | offer | answer | candidate | error
	ID         string      `json:"id,omitempty"`
	From       string      `json:"from,omitempty"`
	To         string      `json:"to,omitempty"`
	Peers      []string    `json:"peers,omitempty"`
	SDP        string      `json:"sdp,omitempty"`
	SDPType    int         `json:"sdpType,omitempty"`
	Candidate  *candidate  `json:"candidate,omitempty"`
	ICEServers []iceServer `json:"ice,omitempty"`
	Error      string      `json:"error,omitempty"`
}

type candidate struct {
	Candidate        string  `json:"candidate"`
	SDPMid           *string `json:"sdpMid,omitempty"`
	SDPMLineIndex    *uint16 `json:"sdpMLineIndex,omitempty"`
	UsernameFragment *string `json:"usernameFragment,omitempty"`
}

type iceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// peerConn couples a PeerConnection with its state. mu guards dc and the
// pending candidate queues; sdpMu serializes the SDP operations (offer /
// answer / setLocalDescription / setRemoteDescription) so concurrent calls
// on one browser RTCPeerConnection cannot race: the browser dispatches ICE
// and data-channel callbacks and the signaling messages on different
// goroutines (see the event-loop note above).
type peerConn struct {
	mu    sync.Mutex
	sdpMu sync.Mutex

	pc *webrtc.PeerConnection
	dc *webrtc.DataChannel

	// offered is set once an offer has been sent for this connection, so
	// a second click cannot drive a duplicate offer.
	offered bool

	// pendingSend holds locally gathered candidates that arrived before
	// the remote description; they are flushed once it is set.
	pendingSend []candidate
	// pendingAdd holds remote candidates that arrived before the remote
	// description; they are added to the PeerConnection once it is set.
	pendingAdd []candidate
}

var (
	socketMu     sync.Mutex
	socket       js.Value
	myID         string
	connsMu      sync.Mutex
	conns        = map[string]*peerConn{}
	pendingCands = map[string][]candidate{} // candidates for not-yet-created connections
	iceMu        sync.Mutex
	iceCfg       []webrtc.ICEServer
	logMu        sync.Mutex
)

func main() {
	js.Global().Set("connect", js.FuncOf(connect))
	js.Global().Set("disconnect", js.FuncOf(disconnect))
	js.Global().Set("connectToPeer", js.FuncOf(connectToPeerJS))
	js.Global().Set("sendToAll", js.FuncOf(sendToAllJS))
	js.Global().Set("clearLog", js.FuncOf(clearLog))
	logLine("wasm client loaded")
	select {}
}

// ---------------------------------------------------------------------------
// JS bindings
// ---------------------------------------------------------------------------

func connect(_ js.Value, _ []js.Value) any {
	socketMu.Lock()
	ready := !socket.IsUndefined() && !socket.IsNull() && socket.Get("readyState").Int() == 1
	socketMu.Unlock()
	if ready {
		logLine("already connected")
		return nil
	}
	url := "wss://" + js.Global().Get("location").Get("host").String() + "/signalingserver"
	socketMu.Lock()
	socket = js.Global().Get("WebSocket").New(url)
	socketMu.Unlock()
	socket.Set("onopen", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		logLine("signaling: connected to " + url)
		return nil
	}))
	socket.Set("onmessage", js.FuncOf(func(_ js.Value, args []js.Value) any {
		var msg sigMsg
		if err := json.Unmarshal([]byte(args[0].Get("data").String()), &msg); err != nil {
			logLine("signaling: bad message: " + err.Error())
			return nil
		}
		handleSignal(msg)
		return nil
	}))
	socket.Set("onclose", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		logLine("signaling: connection closed")
		return nil
	}))
	socket.Set("onerror", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		logLine("signaling: connection error")
		return nil
	}))
	logLine("signaling: connecting to " + url)
	return nil
}

func disconnect(_ js.Value, _ []js.Value) any {
	socketMu.Lock()
	ready := !socket.IsUndefined() && !socket.IsNull() && socket.Get("readyState").Int() == 1
	if ready {
		socket.Call("close")
	}
	socketMu.Unlock()
	if ready {
		logLine("signaling: disconnected")
	}
	return nil
}

func connectToPeerJS(_ js.Value, _ []js.Value) any {
	id := element("peerIDInput").Get("value").String()
	if id == "" || id == myID {
		logLine("enter the ID of another peer")
		return nil
	}
	// CreateOffer/SetLocalDescription block on JS promises, which must not
	// happen on the event-handler goroutine (see package comment).
	go connectToPeer(id)
	return nil
}

func sendToAllJS(_ js.Value, _ []js.Value) any {
	text := element("message").Get("value").String()
	if text == "" {
		logLine("nothing to send: message is empty")
		return nil
	}
	connsMu.Lock()
	defer connsMu.Unlock()
	open, total := 0, len(conns)
	for id, pcw := range conns {
		pcw.mu.Lock()
		dc := pcw.dc
		pcw.mu.Unlock()
		if dc == nil || dc.ReadyState() != webrtc.DataChannelStateOpen {
			continue
		}
		open++
		if err := dc.SendText(text); err != nil {
			logLine(fmt.Sprintf("send to %s: %v", id, err))
		}
	}
	if open == 0 {
		logLine(fmt.Sprintf("no open data channels to send on (connected to %d peer(s))", total))
		return nil
	}
	logLine(fmt.Sprintf("sent %q to %d of %d peer(s)", text, open, total))
	return nil
}

func clearLog(_ js.Value, _ []js.Value) any {
	element("logArea").Set("innerHTML", "")
	return nil
}

// ---------------------------------------------------------------------------
// Signaling
// ---------------------------------------------------------------------------

func handleSignal(msg sigMsg) {
	switch msg.Type {
	case "welcome":
		myID = msg.ID
		iceMu.Lock()
		iceCfg = nil
		for _, s := range msg.ICEServers {
			iceCfg = append(iceCfg, webrtc.ICEServer{
				URLs:           s.URLs,
				Username:       s.Username,
				Credential:     s.Credential,
				CredentialType: webrtc.ICECredentialTypePassword,
			})
		}
		iceMu.Unlock()
		logLine(fmt.Sprintf("signaling: welcome, my ID is %s, ICE servers: %v", myID, iceCfg))
		element("myID").Set("innerHTML", "my ID: <b>"+myID+"</b>")
		updatePeers(msg.Peers)
	case "peers":
		updatePeers(msg.Peers)
	case "error":
		logLine("signaling error: " + msg.Error)
	case "offer", "answer", "candidate":
		// SetRemoteDescription/CreateAnswer/AddICECandidate block on JS
		// promises; run them off the event-handler goroutine.
		switch msg.Type {
		case "offer":
			go handleOffer(msg)
		case "answer":
			go handleAnswer(msg)
		case "candidate":
			go handleCandidate(msg)
		}
	}
}

func sendSignal(msg sigMsg) {
	data, err := json.Marshal(msg)
	if err != nil {
		logLine("marshal: " + err.Error())
		return
	}
	socketMu.Lock()
	defer socketMu.Unlock()
	if socket.IsUndefined() || socket.IsNull() || socket.Get("readyState").Int() != 1 {
		logLine("signaling socket not open, dropping " + msg.Type + " message")
		return
	}
	socket.Call("send", string(data))
}

func updatePeers(peers []string) {
	rendered := ""
	for _, id := range peers {
		rendered += "<div>" + id + "</div>"
	}
	if rendered == "" {
		rendered = "(no other peers connected)"
	}
	element("peers").Set("innerHTML", rendered)
}

// ---------------------------------------------------------------------------
// Peer connections
// ---------------------------------------------------------------------------

// connectToPeer creates (or reuses) the PeerConnection for the remote peer,
// opens the offerer-side data channel and sends an offer. It must run on a
// goroutine other than the event-handler goroutine (see package comment),
// and the per-connection sdpMu serializes it against a racing incoming
// offer/answer on the same PeerConnection.
func connectToPeer(id string) {
	pcw := ensurePeerConn(id)
	if pcw == nil {
		logLine("connect to " + id + ": failed to create peer connection")
		return
	}
	pcw.sdpMu.Lock()
	defer pcw.sdpMu.Unlock()
	pcw.mu.Lock()
	offered, dc := pcw.offered, pcw.dc
	pcw.mu.Unlock()
	if offered {
		logLine("already sent an offer to " + id + ", waiting for the answer")
		return
	}
	if dc == nil {
		dc, err := pcw.pc.CreateDataChannel("chat", nil)
		if err != nil {
			logLine("create data channel: " + err.Error())
			return
		}
		pcw.mu.Lock()
		pcw.dc = dc
		pcw.mu.Unlock()
		attachDataChannel(dc)
	}
	offer, err := pcw.pc.CreateOffer(nil)
	if err != nil {
		logLine("create offer: " + err.Error())
		return
	}
	if err := pcw.pc.SetLocalDescription(offer); err != nil {
		logLine("set local description: " + err.Error())
		return
	}
	pcw.mu.Lock()
	pcw.offered = true
	pcw.mu.Unlock()
	logLine("sent offer to " + id)
	sendSignal(sigMsg{Type: "offer", To: id, SDP: offer.SDP, SDPType: int(offer.Type)})
}

// ensurePeerConn returns the peer connection for the remote peer, creating it
// with the announced ICE servers when it does not exist yet.
func ensurePeerConn(id string) *peerConn {
	connsMu.Lock()
	defer connsMu.Unlock()
	if pcw, ok := conns[id]; ok {
		return pcw
	}
	iceMu.Lock()
	cfg := webrtc.Configuration{ICEServers: append([]webrtc.ICEServer(nil), iceCfg...)}
	iceMu.Unlock()
	pc, err := webrtc.NewPeerConnection(cfg)
	if err != nil {
		logLine("new peer connection: " + err.Error())
		return nil
	}
	pcw := &peerConn{pc: pc}
	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		init := candidateFromICECandidate(c)
		pcw.mu.Lock()
		if pc.RemoteDescription() == nil {
			// Trickle: queue until the remote description is set.
			pcw.pendingSend = append(pcw.pendingSend, init)
			pcw.mu.Unlock()
			return
		}
		pcw.mu.Unlock()
		sendSignal(sigMsg{Type: "candidate", To: id, Candidate: &init})
	})
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		pcw.mu.Lock()
		pcw.dc = dc
		pcw.mu.Unlock()
		attachDataChannel(dc)
	})
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		logLine(fmt.Sprintf("connection with %s: %s", id, s))
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed {
			connsMu.Lock()
			delete(conns, id)
			delete(pendingCands, id)
			connsMu.Unlock()
			logLine(fmt.Sprintf("connection with %s gone (%s), reconnect by entering the peer ID", id, s))
		}
	})
	// Candidates that arrived before this connection existed.
	if cands := pendingCands[id]; len(cands) > 0 {
		pcw.pendingAdd = append(pcw.pendingAdd, cands...)
		delete(pendingCands, id)
	}
	conns[id] = pcw
	return pcw
}

func attachDataChannel(dc *webrtc.DataChannel) {
	dc.OnOpen(func() {
		logLine(fmt.Sprintf("data channel %q open", dc.Label()))
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		logLine(fmt.Sprintf("message on %q: %s", dc.Label(), string(msg.Data)))
	})
	dc.OnClose(func() {
		logLine(fmt.Sprintf("data channel %q closed", dc.Label()))
	})
}

// handleOffer answers an incoming offer, creating the PeerConnection on
// demand (full-mesh: the other peer initiated).
func handleOffer(msg sigMsg) {
	pcw := ensurePeerConn(msg.From)
	if pcw == nil {
		return
	}
	pcw.sdpMu.Lock()
	defer pcw.sdpMu.Unlock()
	desc := webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: msg.SDP}
	if err := pcw.pc.SetRemoteDescription(desc); err != nil {
		logLine("set remote offer: " + err.Error())
		return
	}
	pcw.flushPending(msg.From)
	answer, err := pcw.pc.CreateAnswer(nil)
	if err != nil {
		logLine("create answer: " + err.Error())
		return
	}
	if err := pcw.pc.SetLocalDescription(answer); err != nil {
		logLine("set local answer: " + err.Error())
		return
	}
	logLine("sent answer to " + msg.From)
	sendSignal(sigMsg{Type: "answer", To: msg.From, SDP: answer.SDP, SDPType: int(answer.Type)})
}

func handleAnswer(msg sigMsg) {
	connsMu.Lock()
	pcw := conns[msg.From]
	connsMu.Unlock()
	if pcw == nil {
		logLine("answer from unknown peer " + msg.From)
		return
	}
	pcw.sdpMu.Lock()
	defer pcw.sdpMu.Unlock()
	desc := webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: msg.SDP}
	if err := pcw.pc.SetRemoteDescription(desc); err != nil {
		logLine("set remote answer: " + err.Error())
		return
	}
	pcw.flushPending(msg.From)
}

func handleCandidate(msg sigMsg) {
	if msg.Candidate == nil {
		return
	}
	connsMu.Lock()
	pcw, ok := conns[msg.From]
	if !ok {
		// The connection for this peer does not exist yet (e.g. the
		// candidate raced ahead of the offer); keep it until it does.
		pendingCands[msg.From] = append(pendingCands[msg.From], *msg.Candidate)
		connsMu.Unlock()
		return
	}
	connsMu.Unlock()
	pcw.mu.Lock()
	if pcw.pc.RemoteDescription() == nil {
		pcw.pendingAdd = append(pcw.pendingAdd, *msg.Candidate)
		pcw.mu.Unlock()
		return
	}
	pcw.mu.Unlock()
	addICECandidate(pcw.pc, msg.From, *msg.Candidate)
}

func addICECandidate(pc *webrtc.PeerConnection, from string, c candidate) {
	if err := pc.AddICECandidate(webrtc.ICECandidateInit{
		Candidate:        c.Candidate,
		SDPMid:           c.SDPMid,
		SDPMLineIndex:    c.SDPMLineIndex,
		UsernameFragment: c.UsernameFragment,
	}); err != nil {
		logLine("add ICE candidate from " + from + ": " + err.Error())
	}
}

// flushPending sends ICE candidates that were gathered before the remote
// description arrived and adds remote candidates that were queued until the
// remote description was set.
func (pcw *peerConn) flushPending(to string) {
	pcw.mu.Lock()
	send, add := pcw.pendingSend, pcw.pendingAdd
	pcw.pendingSend, pcw.pendingAdd = nil, nil
	pcw.mu.Unlock()
	for _, c := range send {
		c := c
		sendSignal(sigMsg{Type: "candidate", To: to, Candidate: &c})
	}
	for _, c := range add {
		c := c
		addICECandidate(pcw.pc, to, c)
	}
}

func candidateFromICECandidate(c *webrtc.ICECandidate) candidate {
	init := c.ToJSON()
	return candidate{
		Candidate:        init.Candidate,
		SDPMid:           init.SDPMid,
		SDPMLineIndex:    init.SDPMLineIndex,
		UsernameFragment: init.UsernameFragment,
	}
}

// ---------------------------------------------------------------------------
// DOM helpers
// ---------------------------------------------------------------------------

func element(id string) js.Value {
	return js.Global().Get("document").Call("getElementById", id)
}

func logLine(line string) {
	fmt.Println(line)
	// The DOM log appends HTML; escape the line so peer-controlled text
	// (signaling error details, data-channel messages) cannot inject
	// markup into the page. A mutex keeps concurrent loggers from
	// dropping lines.
	logMu.Lock()
	defer logMu.Unlock()
	el := element("logArea")
	el.Set("innerHTML", el.Get("innerHTML").String()+"* "+html.EscapeString(line)+"<br>")
}
