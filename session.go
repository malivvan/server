package server

import "github.com/malivvan/server/session"

// Sessions is a middleware that attaches the request's session registry to
// the request context before any downstream middleware replaces the request,
// so session values survive r.WithContext reassignments across the middleware
// stack. It is optional: the typed GetSession/SaveSession helpers create the
// registry lazily when it is not already present.
//
// Example:
//
//	r := server.NewRouter()
//	r.Use(server.Sessions)
//
//	store := session.NewCookieStore([]byte("auth-key"))
//
//	r.Get("/", func(w server.ResponseWriter, r *server.Request) {
//		s, err := server.GetSession(r, store, "my-session")
//		if err != nil {
//			http.Error(w, err.Error(), http.StatusInternalServerError)
//			return
//		}
//		defer server.SaveSession(r, w)
//		s.Values["visits"] = ...
//	})
var Sessions = func(next Handler) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		// GetRegistry attaches (or returns) the registry on the request's
		// embedded *http.Request. Running it before downstream middlewares
		// means every chained WithContext call keeps the registry reachable.
		session.GetRegistry(r.Request)
		next.ServeHTTP(w, r)
	})
}

// GetSession returns the session registered for the request under name from
// store, creating and registering it if needed. Repeated calls for the same
// name within one request return the same session instance.
//
// It is a thin wrapper around Store.Get that works with the server's Request
// type; the underlying registry is stored on the request context.
func GetSession(r *Request, store session.Store, name string) (*session.Session, error) {
	// Re-anchor the registry on the current request: GetRegistry stores the
	// registry on the embedded *http.Request it is given, and middlewares
	// may have replaced the request since the registry was first created.
	session.GetRegistry(r.Request)
	return store.Get(r.Request, name)
}

// SaveSession saves all sessions registered for the request, writing their
// cookies to w. It should be called before writing the response body or
// returning from the handler.
func SaveSession(r *Request, w ResponseWriter) error {
	return session.Save(r.Request, w)
}
