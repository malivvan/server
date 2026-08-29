//go:build js && wasm
// +build js,wasm

// Package main is the browser client for the webrtc-meet example: a
// text + audio + video meeting. It connects to the WebSocket signaling
// server with a chosen display name, acquires the camera and microphone
// with getUserMedia, and builds one RTCPeerConnection per participant
// (backed by the browser's native WebRTC stack) into a full mesh of
// audio/video streams plus one "chat" data channel per peer. Audio and
// video can be muted/unmuted on demand and the participant can disconnect.
//
// # A note on the JavaScript event loop
//
// The browser's WebRTC and media APIs are promise-based. On GOOS=js the Go
// runtime treats the browser event loop as an external actor: when the
// event-handler goroutine that received a DOM or WebSocket event blocks
// waiting for a JS promise (as pion's CreateOffer/CreateAnswer/
// SetLocalDescription/... and getUserMedia do), the runtime can no longer
// return control to the event loop, the promise never settles, and the
// program dies with "all goroutines are asleep - deadlock!". All blocking
// promise work must therefore run on a goroutine other than the
// event-handler goroutine. pion exposes the raw browser RTCPeerConnection
// via PeerConnection.JSValue(), so media tracks are added and received
// through syscall/js directly (getUserMedia / addTrack / ontrack).
package main

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"sync"
	"syscall/js"
	"time"

	"github.com/pion/webrtc/v4"
)

// sigMsg mirrors the signaling protocol of the server.
type sigMsg struct {
	Type       string      `json:"type"` // join | welcome | peers | offer | answer | candidate | error
	ID         string      `json:"id,omitempty"`
	Name       string      `json:"name,omitempty"`
	From       string      `json:"from,omitempty"`
	To         string      `json:"to,omitempty"`
	Peers      []peerInfo  `json:"peers,omitempty"`
	SDP        string      `json:"sdp,omitempty"`
	SDPType    int         `json:"sdpType,omitempty"`
	Candidate  *candidate  `json:"candidate,omitempty"`
	ICEServers []iceServer `json:"ice,omitempty"`
	Error      string      `json:"error,omitempty"`
}

type peerInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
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

// chatMsg is the JSON payload exchanged over the per-peer chat data channel.
type chatMsg struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// peerConn couples a PeerConnection with its state. mu guards dc and the
// pending candidate queues; sdpMu serializes the SDP operations (offer /
// answer / setLocalDescription / setRemoteDescription) so concurrent calls
// on one browser RTCPeerConnection cannot race.
type peerConn struct {
	mu    sync.Mutex
	sdpMu sync.Mutex

	pc *webrtc.PeerConnection
	dc *webrtc.DataChannel

	// name is the display name of the remote participant.
	name string
	// ontrack keeps the raw JS ontrack handler alive for the lifetime of
	// the connection.
	ontrack js.Value

	// offered is set once an offer has been sent for this connection.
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
	myID, myName string

	connsMu      sync.Mutex
	conns        = map[string]*peerConn{}
	pendingCands = map[string][]candidate{} // candidates for not-yet-created connections
	knownPeers   = map[string]string{}      // peer ID -> display name

	iceMu  sync.Mutex
	iceCfg []webrtc.ICEServer

	mediaMu     sync.Mutex
	localStream js.Value      // MediaStream from getUserMedia
	localAudio  js.Value      // MediaStreamTrack (audio), may be Undefined
	localVideo  js.Value      // MediaStreamTrack (video), may be Undefined
	mediaReady  chan struct{} // closed after the media attempt finishes

	logMu sync.Mutex
)

func main() {
	js.Global().Set("join", js.FuncOf(join))
	js.Global().Set("sendChat", js.FuncOf(sendChatJS))
	js.Global().Set("toggleAudio", js.FuncOf(toggleAudio))
	js.Global().Set("toggleVideo", js.FuncOf(toggleVideo))
	js.Global().Set("disconnect", js.FuncOf(disconnect))
	js.Global().Set("clearLog", js.FuncOf(clearLog))
	logLine("wasm client loaded")
	select {}
}

// ---------------------------------------------------------------------------
// JS bindings
// ---------------------------------------------------------------------------

func join(_ js.Value, _ []js.Value) any {
	socketMu.Lock()
	state := -1
	if !socket.IsUndefined() && !socket.IsNull() {
		state = socket.Get("readyState").Int()
	}
	socketMu.Unlock()
	if state == 0 {
		logLine("already joining")
		return nil
	}
	if state == 1 {
		logLine("already joined")
		return nil
	}
	name := strings.TrimSpace(element("nameInput").Get("value").String())
	if name == "" {
		logLine("enter a display name first")
		return nil
	}
	myName = name

	scheme := "ws"
	if js.Global().Get("location").Get("protocol").String() == "https:" {
		scheme = "wss"
	}
	url := scheme + "://" + js.Global().Get("location").Get("host").String() + "/signalingserver"
	socketMu.Lock()
	socket = js.Global().Get("WebSocket").New(url)
	socketMu.Unlock()
	socket.Set("onopen", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		logLine("signaling: connected to " + url)
		sendSignal(sigMsg{Type: "join", Name: myName})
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

	// Camera/microphone acquisition must not run on the event-handler
	// goroutine (getUserMedia returns a promise; see package comment).
	// Capture the readiness channel locally so a second join (or a
	// disconnect + re-join) cannot race two goroutines closing it.
	mediaMu.Lock()
	ch := make(chan struct{})
	mediaReady = ch
	mediaMu.Unlock()
	go acquireMedia(ch)
	return nil
}

// acquireMedia requests the camera and microphone and wires the local
// preview. It closes ready when the attempt finishes (success or failure),
// so connections can proceed without media when denied.
func acquireMedia(ready chan struct{}) {
	defer close(ready)
	md := js.Global().Get("navigator").Get("mediaDevices")
	if md.IsUndefined() || md.IsNull() {
		// Insecure origins (plain http on a remote host) have no
		// mediaDevices; continue as a text-only meeting instead of
		// panicking on the JS call.
		logLine("media devices unavailable (camera/microphone need a secure origin) - continuing without media")
		return
	}
	constraints := map[string]any{"audio": true, "video": true}
	promise := md.Call("getUserMedia", constraints)
	stream, err := awaitJS(promise)
	if err != nil {
		logLine("camera/microphone unavailable or denied (" + err.Error() + ") - continuing without media")
		return
	}
	// The user may have disconnected while the permission prompt was open.
	socketMu.Lock()
	state := -1
	if !socket.IsUndefined() && !socket.IsNull() {
		state = socket.Get("readyState").Int()
	}
	socketMu.Unlock()
	if state != 1 {
		stopTracks(stream)
		logLine("media acquired after disconnect, stopped")
		return
	}
	mediaMu.Lock()
	localStream = stream
	tracks := stream.Call("getTracks")
	for i := 0; i < tracks.Length(); i++ {
		t := tracks.Index(i)
		switch t.Get("kind").String() {
		case "audio":
			localAudio = t
		case "video":
			localVideo = t
		}
	}
	mediaMu.Unlock()
	element("localVideo").Set("srcObject", stream)
	logLine("camera and microphone ready")
}

// stopTracks stops every track of a MediaStream, turning the camera and
// microphone off.
func stopTracks(stream js.Value) {
	if stream.IsUndefined() || stream.IsNull() {
		return
	}
	tracks := stream.Call("getTracks")
	for i := 0; i < tracks.Length(); i++ {
		tracks.Index(i).Call("stop")
	}
}

// awaitJS resolves a JS promise without blocking the event loop: the
// then/catch callbacks hand the result over from a separate goroutine so
// the event-handler goroutine can return immediately.
func awaitJS(promise js.Value) (js.Value, error) {
	results := make(chan js.Value, 1)
	errs := make(chan error, 1)
	then := js.FuncOf(func(this js.Value, args []js.Value) any {
		go func() { results <- args[0] }()
		return js.Undefined()
	})
	defer then.Release()
	catch := js.FuncOf(func(this js.Value, args []js.Value) any {
		go func() { errs <- js.Error{args[0]} }()
		return js.Undefined()
	})
	defer catch.Release()
	promise.Call("then", then).Call("catch", catch)
	select {
	case v := <-results:
		return v, nil
	case e := <-errs:
		return js.Undefined(), e
	}
}

// waitMedia blocks (on a non-event goroutine) until the media attempt has
// finished, with a timeout so a lingering permission prompt cannot stall
// the meeting.
func waitMedia() {
	mediaMu.Lock()
	ch := mediaReady
	mediaMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		logLine("still waiting for camera/microphone permission - continuing without media")
	}
}

func sendChatJS(_ js.Value, _ []js.Value) any {
	text := strings.TrimSpace(element("chatInput").Get("value").String())
	if text == "" {
		return nil
	}
	element("chatInput").Set("value", "")
	renderChat(myName, text)
	connsMu.Lock()
	defer connsMu.Unlock()
	open := 0
	for id, pcw := range conns {
		pcw.mu.Lock()
		dc := pcw.dc
		pcw.mu.Unlock()
		if dc == nil || dc.ReadyState() != webrtc.DataChannelStateOpen {
			continue
		}
		open++
		data, err := json.Marshal(chatMsg{Name: myName, Text: text})
		if err != nil {
			continue
		}
		if err := dc.SendText(string(data)); err != nil {
			logLine(fmt.Sprintf("send to %s: %v", id, err))
		}
	}
	if open == 0 {
		logLine("no open data channels yet, message not delivered")
	}
	return nil
}

// toggleAudio and toggleVideo mute/unmute the local tracks on demand by
// flipping MediaStreamTrack.enabled (the browser sends silence/black
// frames while disabled).
func toggleAudio(_ js.Value, _ []js.Value) any {
	mediaMu.Lock()
	t := localAudio
	mediaMu.Unlock()
	if t.IsUndefined() || t.IsNull() {
		logLine("no local audio track")
		return nil
	}
	enabled := !t.Get("enabled").Bool()
	t.Set("enabled", enabled)
	setBtnLabel("audioBtn", "Mute audio", "Unmute audio", enabled)
	logLine("audio " + onOff(enabled))
	return nil
}

func toggleVideo(_ js.Value, _ []js.Value) any {
	mediaMu.Lock()
	t := localVideo
	mediaMu.Unlock()
	if t.IsUndefined() || t.IsNull() {
		logLine("no local video track")
		return nil
	}
	enabled := !t.Get("enabled").Bool()
	t.Set("enabled", enabled)
	setBtnLabel("videoBtn", "Disable video", "Enable video", enabled)
	logLine("video " + onOff(enabled))
	return nil
}

func onOff(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}

func setBtnLabel(id, onLabel, offLabel string, enabled bool) {
	label := offLabel
	if enabled {
		label = onLabel
	}
	element(id).Set("innerHTML", label)
}

func disconnect(_ js.Value, _ []js.Value) any {
	// Stop the local camera and microphone.
	mediaMu.Lock()
	if !localStream.IsUndefined() && !localStream.IsNull() {
		stopTracks(localStream)
		localStream = js.Undefined()
		localAudio, localVideo = js.Undefined(), js.Undefined()
	}
	mediaMu.Unlock()
	element("localVideo").Set("srcObject", js.Null())

	// Close every peer connection (synchronous browser call, safe on the
	// event-handler goroutine).
	connsMu.Lock()
	for id, pcw := range conns {
		if err := pcw.pc.Close(); err != nil {
			logLine(fmt.Sprintf("close %s: %v", id, err))
		}
		delete(conns, id)
	}
	pendingCands = map[string][]candidate{}
	knownPeers = map[string]string{}
	connsMu.Unlock()
	element("videoGrid").Set("innerHTML", "")
	element("peers").Set("innerHTML", "(disconnected)")

	socketMu.Lock()
	if !socket.IsUndefined() && !socket.IsNull() && socket.Get("readyState").Int() == 1 {
		socket.Call("close")
	}
	socket = js.Undefined()
	socketMu.Unlock()

	logLine("disconnected")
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
		element("myID").Set("innerHTML", "joined as <b>"+html.EscapeString(myName)+"</b> ("+myID+")")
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
		logLine(fmt.Sprintf("signaling: welcome, you are %s (%s), %d participant(s) in the meeting", myName, myID, len(msg.Peers)))
		updatePeers(msg.Peers)
		offerToNewPeers()
	case "peers":
		updatePeers(msg.Peers)
		offerToNewPeers()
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

// updatePeers re-renders the participant list. Callers must not hold
// connsMu.
func updatePeers(peers []peerInfo) {
	connsMu.Lock()
	defer connsMu.Unlock()
	knownPeers = map[string]string{}
	rendered := ""
	for _, p := range peers {
		knownPeers[p.ID] = p.Name
		if pcw := conns[p.ID]; pcw != nil {
			pcw.setName(p.Name)
		}
		rendered += "<div>" + html.EscapeString(p.Name) + " (" + p.ID + ")</div>"
	}
	if rendered == "" {
		rendered = "(waiting for other participants)"
	}
	element("peers").Set("innerHTML", rendered)
}

// offerToNewPeers connects to every known participant that this peer has
// not connected to yet. To avoid glare (two simultaneous offers), the
// participant with the lexicographically smaller signaling ID is the
// offerer for each pair; the other side answers the incoming offer.
func offerToNewPeers() {
	connsMu.Lock()
	defer connsMu.Unlock()
	for id := range knownPeers {
		if id == myID || id < myID {
			continue // the other side offers to us
		}
		if _, ok := conns[id]; ok {
			continue
		}
		// Connect on a non-event goroutine (SDP calls block on promises).
		go connectToPeer(id)
	}
}

// ---------------------------------------------------------------------------
// Peer connections
// ---------------------------------------------------------------------------

// connectToPeer creates (or reuses) the PeerConnection for the remote peer,
// adds the local audio/video tracks, opens the offerer-side chat data
// channel and sends an offer. It must run on a goroutine other than the
// event-handler goroutine (see package comment), and the per-connection
// sdpMu serializes it against a racing incoming offer/answer.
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
	logLine("sent offer to " + pcw.getName() + " (" + id + ")")
	sendSignal(sigMsg{Type: "offer", To: id, SDP: offer.SDP, SDPType: int(offer.Type)})
}

// ensurePeerConn returns the peer connection for the remote peer, creating
// it with the announced ICE servers and the local media tracks when it does
// not exist yet.
func ensurePeerConn(id string) *peerConn {
	waitMedia() // offer/answer must include whatever media we got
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
	pcw := &peerConn{pc: pc, name: knownPeers[id]}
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
		logLine(fmt.Sprintf("connection with %s (%s): %s", pcw.getName(), id, s))
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed {
			connsMu.Lock()
			delete(conns, id)
			delete(pendingCands, id)
			connsMu.Unlock()
			if el := element("video-" + id); !el.IsUndefined() && !el.IsNull() {
				el.Set("srcObject", js.Null())
			}
			logLine(fmt.Sprintf("connection with %s gone (%s)", id, s))
		}
	})

	// Receive the remote audio/video: raw browser API, since pion's js
	// build has no media abstraction.
	pcw.ontrack = js.FuncOf(func(this js.Value, args []js.Value) any {
		evt := args[0]
		stream := evt.Get("streams").Index(0)
		if stream.IsUndefined() || stream.IsNull() {
			stream = js.Global().Get("MediaStream").New(evt.Get("track"))
		}
		attachRemoteVideo(id, pcw.getName(), stream)
		return nil
	}).Value
	pc.JSValue().Set("ontrack", pcw.ontrack)

	// Add our camera and microphone to the connection (raw browser API).
	mediaMu.Lock()
	stream := localStream
	mediaMu.Unlock()
	if !stream.IsUndefined() && !stream.IsNull() {
		tracks := stream.Call("getTracks")
		for i := 0; i < tracks.Length(); i++ {
			pc.JSValue().Call("addTrack", tracks.Index(i), stream)
		}
	}

	// Candidates that arrived before this connection existed.
	if cands := pendingCands[id]; len(cands) > 0 {
		pcw.pendingAdd = append(pcw.pendingAdd, cands...)
		delete(pendingCands, id)
	}
	conns[id] = pcw
	return pcw
}

func attachRemoteVideo(id, name string, stream js.Value) {
	el := element("video-" + id)
	if el.IsUndefined() || el.IsNull() {
		grid := element("videoGrid")
		tile := js.Global().Get("document").Call("createElement", "div")
		tile.Set("className", "tile")
		video := js.Global().Get("document").Call("createElement", "video")
		video.Set("id", "video-"+id)
		video.Set("autoplay", true)
		video.Set("playsinline", true)
		label := js.Global().Get("document").Call("createElement", "div")
		label.Set("className", "tile-label")
		label.Set("innerHTML", html.EscapeString(name))
		tile.Call("appendChild", video)
		tile.Call("appendChild", label)
		grid.Call("appendChild", tile)
		el = video
	}
	el.Set("srcObject", stream)
	logLine("receiving audio/video from " + name + " (" + id + ")")
}

func attachDataChannel(dc *webrtc.DataChannel) {
	dc.OnOpen(func() {
		logLine(fmt.Sprintf("chat channel with %q open", dc.Label()))
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		var m chatMsg
		if err := json.Unmarshal(msg.Data, &m); err != nil {
			renderChat("?", string(msg.Data))
			return
		}
		renderChat(m.Name, m.Text)
	})
	dc.OnClose(func() {
		logLine(fmt.Sprintf("chat channel %q closed", dc.Label()))
	})
}

// handleOffer answers an incoming offer, creating the PeerConnection on
// demand.
func handleOffer(msg sigMsg) {
	pcw := ensurePeerConn(msg.From)
	if pcw == nil {
		return
	}
	if msg.Name != "" {
		pcw.setName(msg.Name)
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
	logLine("sent answer to " + pcw.getName() + " (" + msg.From + ")")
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
	if msg.Name != "" {
		pcw.setName(msg.Name)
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
		// The connection for this peer does not exist yet; keep the
		// candidate until it does.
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

// setName and getName guard the remote display name, which is written by
// the signaling handlers and read by connection callbacks on other
// goroutines.
func (pcw *peerConn) setName(name string) {
	pcw.mu.Lock()
	pcw.name = name
	pcw.mu.Unlock()
}

func (pcw *peerConn) getName() string {
	pcw.mu.Lock()
	defer pcw.mu.Unlock()
	return pcw.name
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

func renderChat(name, text string) {
	// The chat area holds HTML; escape everything so participant-controlled
	// text cannot inject markup into the page.
	logMu.Lock()
	defer logMu.Unlock()
	el := element("chatArea")
	el.Set("innerHTML", el.Get("innerHTML").String()+
		"<div><b>"+html.EscapeString(name)+":</b> "+html.EscapeString(text)+"</div>")
}

func logLine(line string) {
	fmt.Println(line)
	logMu.Lock()
	defer logMu.Unlock()
	el := element("logArea")
	el.Set("innerHTML", el.Get("innerHTML").String()+"* "+html.EscapeString(line)+"<br>")
}
