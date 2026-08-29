package server

// Handler responds to a server.Request. The ResponseWriter allows the handler
// to write a normal HTTP response or to upgrade the connection to WebSocket
// (HTTP/1) or WebTransport (HTTP/3).
type Handler interface {
	ServeHTTP(ResponseWriter, *Request)
}

// HandlerFunc adapts a plain function to the Handler interface.
type HandlerFunc func(ResponseWriter, *Request)

// ServeHTTP calls f(w, r).
func (f HandlerFunc) ServeHTTP(w ResponseWriter, r *Request) {
	f(w, r)
}
