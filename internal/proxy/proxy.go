// Package proxy mounts the npm, PyPI, and Go-module backends under path
// prefixes behind a single HTTP server, plus /healthz and /status. The prefix
// routing lets one host serve every ecosystem (cooldown.dev.cobl.io/npm, /pypi,
// /go).
package proxy

import (
	"encoding/json"
	"net/http"
)

// Backend is anything that can serve a stripped sub-path (backend.NPM,
// backend.PyPI, backend.GoMod).
type Backend interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
}

// Server holds the routing mux and stats.
type Server struct {
	mux   *http.ServeMux
	stats *Stats
}

// New wires the backends under /npm, /pypi and /go.
func New(npm, pypi, gomod Backend, version string) *Server {
	s := &Server{mux: http.NewServeMux(), stats: NewStats(version)}

	if npm != nil {
		s.mux.Handle("/npm/", readOnly(http.StripPrefix("/npm", s.stats.wrap("npm", npm))))
	}
	if pypi != nil {
		s.mux.Handle("/pypi/", readOnly(http.StripPrefix("/pypi", s.stats.wrap("pypi", pypi))))
	}
	if gomod != nil {
		s.mux.Handle("/go/", readOnly(http.StripPrefix("/go", s.stats.wrap("go", gomod))))
	}

	s.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	s.mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.stats.Snapshot())
	})
	// A bare GET / returns a short human hint rather than a 404.
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("cooldown proxy — npm at /npm, pip at /pypi/simple, go modules at /go. See /status.\n"))
	})

	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

// readOnly rejects mutating HTTP methods before they reach a registry backend.
// The proxy is a read-only gate in front of public registries, so it must never
// relay POST/PUT/DELETE/PATCH to an upstream (open-relay / write-relay risk).
func readOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}
