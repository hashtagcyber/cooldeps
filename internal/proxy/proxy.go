// Package proxy mounts the npm, PyPI, and Go-module backends under path
// prefixes behind a single HTTP server, plus /healthz and /status. The prefix
// routing lets one host serve every ecosystem (one host /npm, /pypi, /go).
package proxy

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
)

// Backend is anything that can serve a stripped sub-path (backend.NPM,
// backend.PyPI, backend.GoMod).
type Backend interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
}

// Server holds the routing mux and stats.
type Server struct {
	mux         *http.ServeMux
	stats       *Stats
	statusToken string
}

// New wires the backends under /npm, /pypi and /go. statusToken, when non-empty,
// gates /status behind a bearer token; when empty, /status is anonymous but
// never reveals the build version (fingerprinting defense).
func New(npm, pypi, gomod Backend, version, statusToken string) *Server {
	s := &Server{mux: http.NewServeMux(), stats: NewStats(version), statusToken: statusToken}

	if npm != nil {
		s.mux.Handle("/npm/", readOnly(http.StripPrefix("/npm", s.stats.wrap("npm", npm))))
	}
	if pypi != nil {
		s.mux.Handle("/pypi/", readOnly(http.StripPrefix("/pypi", s.stats.wrap("pypi", pypi))))
	}
	if gomod != nil {
		s.mux.Handle("/go/", readOnly(http.StripPrefix("/go", s.stats.wrap("go", gomod))))
	}

	s.mux.Handle("/healthz", readOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})))
	s.mux.Handle("/status", readOnly(http.HandlerFunc(s.handleStatus)))
	// A bare GET / returns a short human hint rather than a 404.
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("cooldeps proxy — npm at /npm, pip at /pypi/simple, go modules at /go. See /status.\n"))
	})

	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

// handleStatus serves the per-backend counters. The build version is only
// included for an authenticated caller: when no STATUS_TOKEN is configured the
// version is withheld so an anonymous client cannot fingerprint the build; when
// one is configured, a valid bearer token is required to read /status at all.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap := s.stats.Snapshot()
	if s.statusToken != "" {
		if !bearerEquals(r, s.statusToken) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	} else {
		snap.Version = "" // anonymous: don't leak the build version
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snap)
}

// bearerEquals reports whether the request carries "Authorization: Bearer <token>"
// matching want, compared in constant time.
func bearerEquals(r *http.Request, want string) bool {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	got := strings.TrimSpace(h[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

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
