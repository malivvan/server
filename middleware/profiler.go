//go:build !tinygo

package middleware

import (
	"expvar"
	stdhttp "net/http"
	"net/http/pprof"

	"github.com/malivvan/http"
	"github.com/malivvan/server"
)

// Profiler is a convenient subrouter used for mounting net/http/pprof. ie.
//
//	func MyService() server.Handler {
//		r := server.NewRouter()
//		// ..middlewares
//		r.Mount("/debug", middleware.Profiler())
//		// ..routes
//		return r
//	}
func Profiler() server.Handler {
	r := server.NewRouter()
	r.Use(NoCache)

	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
		http.Redirect(w, r.Request, r.RequestURI+"/pprof/", http.StatusMovedPermanently)
	})
	r.HandleFunc("/pprof", func(w server.ResponseWriter, r *server.Request) {
		http.Redirect(w, r.Request, r.RequestURI+"/", http.StatusMovedPermanently)
	})

	r.HandleFunc("/pprof/*", fromStdHandlerFunc(pprof.Index))
	r.HandleFunc("/pprof/cmdline", fromStdHandlerFunc(pprof.Cmdline))
	r.HandleFunc("/pprof/profile", fromStdHandlerFunc(pprof.Profile))
	r.HandleFunc("/pprof/symbol", fromStdHandlerFunc(pprof.Symbol))
	r.HandleFunc("/pprof/trace", fromStdHandlerFunc(pprof.Trace))
	r.Handle("/vars", fromStdHandler(expvar.Handler()))

	r.Handle("/pprof/goroutine", fromStdHandler(pprof.Handler("goroutine")))
	r.Handle("/pprof/threadcreate", fromStdHandler(pprof.Handler("threadcreate")))
	r.Handle("/pprof/mutex", fromStdHandler(pprof.Handler("mutex")))
	r.Handle("/pprof/heap", fromStdHandler(pprof.Handler("heap")))
	r.Handle("/pprof/block", fromStdHandler(pprof.Handler("block")))
	r.Handle("/pprof/allocs", fromStdHandler(pprof.Handler("allocs")))

	return r
}

// fromStdHandler adapts a net/http handler (such as net/http/pprof) to a
// server.Handler.
func fromStdHandler(h stdhttp.Handler) server.Handler {
	return server.HandlerFunc(func(w server.ResponseWriter, r *server.Request) {
		h.ServeHTTP(&stdResponseWriter{w: w}, stdRequest(r))
	})
}

// fromStdHandlerFunc adapts a net/http handler function to a
// server.HandlerFunc.
func fromStdHandlerFunc(h func(stdhttp.ResponseWriter, *stdhttp.Request)) server.HandlerFunc {
	return server.HandlerFunc(func(w server.ResponseWriter, r *server.Request) {
		h(&stdResponseWriter{w: w}, stdRequest(r))
	})
}

// stdResponseWriter adapts a server.ResponseWriter to the net/http
// ResponseWriter interface expected by net/http/pprof and expvar.
type stdResponseWriter struct {
	w server.ResponseWriter
}

func (s *stdResponseWriter) Header() stdhttp.Header {
	return stdhttp.Header(s.w.Header())
}

func (s *stdResponseWriter) WriteHeader(code int) {
	s.w.WriteHeader(code)
}

func (s *stdResponseWriter) Write(p []byte) (int, error) {
	return s.w.Write(p)
}

// stdRequest copies the exported request fields into a net/http.Request so it
// can be handed to net/http handlers. The embedded fork *http.Request shares
// its field layout with net/http.Request, but the types are distinct, so the
// fields are copied explicitly. pprof and expvar only read these fields (URL,
// Method, Header, Body) and never mutate them.
func stdRequest(r *server.Request) *stdhttp.Request {
	sr := &stdhttp.Request{
		Method:           r.Method,
		URL:              r.URL,
		Proto:            r.Proto,
		ProtoMajor:       r.ProtoMajor,
		ProtoMinor:       r.ProtoMinor,
		Header:           stdhttp.Header(r.Header),
		Body:             r.Body,
		ContentLength:    r.ContentLength,
		TransferEncoding: r.TransferEncoding,
		Close:            r.Close,
		Host:             r.Host,
		RemoteAddr:       r.RemoteAddr,
		RequestURI:       r.RequestURI,
	}
	return sr.WithContext(r.Context())
}
