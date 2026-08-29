package middleware

import (
	"testing"

	"github.com/malivvan/server"
)

func TestURLFormat(t *testing.T) {
	r := server.NewRouter()

	r.Use(URLFormat)

	r.NotFound(func(w server.ResponseWriter, r *server.Request) {
		w.WriteHeader(404)
		w.Write([]byte("nothing here"))
	})

	r.Route("/samples/articles/samples.{articleID}", func(r server.Router) {
		r.Get("/", func(w server.ResponseWriter, r *server.Request) {
			articleID := server.URLParam(r, "articleID")
			w.Write([]byte(articleID))
		})
	})

	r.Route("/articles/{articleID}", func(r server.Router) {
		r.Get("/", func(w server.ResponseWriter, r *server.Request) {
			articleID := server.URLParam(r, "articleID")
			w.Write([]byte(articleID))
		})
	})

	ts := testServer(t, r)
	defer ts.Close()

	if _, resp := testRequest(t, ts, "GET", "/articles/1.json", nil); resp != "1" {
		t.Fatal(resp)
	}
	if _, resp := testRequest(t, ts, "GET", "/articles/1.xml", nil); resp != "1" {
		t.Fatal(resp)
	}
	if _, resp := testRequest(t, ts, "GET", "/samples/articles/samples.1.json", nil); resp != "1" {
		t.Fatal(resp)
	}
	if _, resp := testRequest(t, ts, "GET", "/samples/articles/samples.1.xml", nil); resp != "1" {
		t.Fatal(resp)
	}
}

func TestURLFormatInSubRouter(t *testing.T) {
	r := server.NewRouter()

	r.Route("/articles/{articleID}", func(r server.Router) {
		r.Use(URLFormat)
		r.Get("/subroute", func(w server.ResponseWriter, r *server.Request) {
			articleID := server.URLParam(r, "articleID")
			w.Write([]byte(articleID))
		})
	})

	ts := testServer(t, r)
	defer ts.Close()

	if _, resp := testRequest(t, ts, "GET", "/articles/1/subroute.json", nil); resp != "1" {
		t.Fatal(resp)
	}
}
