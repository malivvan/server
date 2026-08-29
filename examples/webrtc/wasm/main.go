//go:build js && wasm
// +build js,wasm

// Package main is the browser WebRTC client for the webrtc example. It is
// compiled to WebAssembly (GOOS=js GOARCH=wasm) and driven from index.html:
// it connects to the WebSocket signaling server, builds one pion/webrtc
// PeerConnection per remote peer (backed by the browser's native WebRTC
// stack) and exchanges offers/answers/ICE candidates to form a full mesh of
// data channels. ICE candidate gathering goes through the TURN/STUN
// endpoints announced by the server in the welcome message.
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/pion/webrtc/v4"
)

// sigMsg mirrors the signaling protocol of the server.
type sigMsg struct {
	Type       string      `json:"type"` // welcome | peers | offer | answer | candidate
	ID         string      `json:"id,omitempty"`
	From       string      `json:"from,omitempty"`
	To         string      `json:"to,omitempty"`
	Peers      []string    `json:"peers,omitempty"`
	SDP        string      `json:"sdp,omitempty"`
	SDPType    int         `json:"sdpType,omitempty"`
	Candidate  *candidate  `json:"candidate,omitempty"`
	ICEServers []iceServer `json:"ice,omitempty"`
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

// peerConn couples a PeerConnection with its pending ICE candidates (gathered
// before the remote description arrived).
type peerConn struct {
	pc      *webrtc.PeerConnection
	dc      *webrtc.DataChannel
	pending []candidate
}

var (
	socket     js.Value
	myID       string
	iceCfg     []webrtc.ICEServer
	conns      = map[string]*peerConn{}
	knownPeers = []string{}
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
	if !socket.IsUndefined() && !socket.IsNull() && socket.Get("readyState").Int() == 1 {
		logLine("already connected")
		return nil
	}
	url := "wss://" + js.Global().Get("location").Get("host").String() + "/signalingserver"
	socket = js.Global().Get("WebSocket").New(url)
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
	if !socket.IsUndefined() && !socket.IsNull() && socket.Get("readyState").Int() == 1 {
		socket.Call("close")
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
	connectToPeer(id)
	return nil
}

func sendToAllJS(_ js.Value, _ []js.Value) any {
	text := element("message").Get("value").String()
	for id, pcw := range conns {
		if pcw.dc == nil || pcw.dc.ReadyState() != webrtc.DataChannelStateOpen {
			continue
		}
		if err := pcw.dc.SendText(text); err != nil {
			logLine(fmt.Sprintf("send to %s: %v", id, err))
		}
	}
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
		iceCfg = nil
		for _, s := range msg.ICEServers {
			iceCfg = append(iceCfg, webrtc.ICEServer{
				URLs:           s.URLs,
				Username:       s.Username,
				Credential:     s.Credential,
				CredentialType: webrtc.ICECredentialTypePassword,
			})
		}
		logLine(fmt.Sprintf("signaling: welcome, my ID is %s, ICE servers: %v", myID, iceCfg))
		element("myID").Set("innerHTML", "my ID: <b>"+myID+"</b>")
		updatePeers(msg.Peers)
	case "peers":
		updatePeers(msg.Peers)
	case "offer":
		handleOffer(msg)
	case "answer":
		handleAnswer(msg)
	case "candidate":
		handleCandidate(msg)
	}
}

func sendSignal(msg sigMsg) {
	data, err := json.Marshal(msg)
	if err != nil {
		logLine("marshal: " + err.Error())
		return
	}
	socket.Call("send", string(data))
}

func updatePeers(peers []string) {
	knownPeers = peers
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
// opens the offerer-side data channel and sends an offer.
func connectToPeer(id string) {
	pcw := ensurePeerConn(id)
	if pcw.dc == nil {
		dc, err := pcw.pc.CreateDataChannel("chat", nil)
		if err != nil {
			logLine("create data channel: " + err.Error())
			return
		}
		pcw.dc = dc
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
	logLine("sent offer to " + id)
	sendSignal(sigMsg{Type: "offer", To: id, SDP: offer.SDP, SDPType: int(offer.Type)})
}

// ensurePeerConn returns the peer connection for the remote peer, creating it
// with the announced ICE servers when it does not exist yet.
func ensurePeerConn(id string) *peerConn {
	if pcw, ok := conns[id]; ok {
		return pcw
	}
	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{ICEServers: iceCfg})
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
		if pc.RemoteDescription() == nil {
			// Trickle: queue until the remote description is set.
			pcw.pending = append(pcw.pending, init)
			return
		}
		sendSignal(sigMsg{Type: "candidate", To: id, Candidate: &init})
	})
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		pcw.dc = dc
		attachDataChannel(dc)
	})
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		logLine(fmt.Sprintf("connection with %s: %s", id, s))
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed {
			logLine(fmt.Sprintf("connection with %s gone (%s), reconnect by entering the peer ID", id, s))
		}
	})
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
	pcw, ok := conns[msg.From]
	if !ok {
		logLine("answer from unknown peer " + msg.From)
		return
	}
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
	pcw, ok := conns[msg.From]
	if !ok {
		// Candidates can arrive before the offer does; drop them (the
		// offering peer only trickles after our answer anyway).
		return
	}
	if err := pcw.pc.AddICECandidate(webrtc.ICECandidateInit{
		Candidate:        msg.Candidate.Candidate,
		SDPMid:           msg.Candidate.SDPMid,
		SDPMLineIndex:    msg.Candidate.SDPMLineIndex,
		UsernameFragment: msg.Candidate.UsernameFragment,
	}); err != nil {
		logLine("add ICE candidate: " + err.Error())
	}
}

// flushPending sends ICE candidates that were gathered before the remote
// description arrived.
func (pcw *peerConn) flushPending(to string) {
	for _, c := range pcw.pending {
		c := c
		sendSignal(sigMsg{Type: "candidate", To: to, Candidate: &c})
	}
	pcw.pending = nil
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
	el := element("logArea")
	el.Set("innerHTML", el.Get("innerHTML").String()+"* "+line+"<br>")
}
