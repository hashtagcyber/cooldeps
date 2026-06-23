package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type okBackend struct{ served bool }

func (b *okBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.served = true
	w.WriteHeader(http.StatusOK)
}

func TestReadOnlyRejectsMutatingMethods(t *testing.T) {
	npm := &okBackend{}
	srv := New(npm, nil, nil, "test", "")
	h := srv.Handler()

	// GET is allowed and reaches the backend.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/lodash", nil))
	if !npm.served || rec.Code != http.StatusOK {
		t.Fatalf("GET should reach backend: served=%v code=%d", npm.served, rec.Code)
	}

	// Mutating methods are rejected at the router, never reaching the backend.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		npm.served = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/npm/lodash/-/lodash-1.0.0.tgz", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s should be 405, got %d", m, rec.Code)
		}
		if npm.served {
			t.Errorf("%s must not reach the backend", m)
		}
	}
}

func TestHealthzAndStatus(t *testing.T) {
	srv := New(&okBackend{}, nil, nil, "v1", "")
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("healthz: code=%d body=%q", rec.Code, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("status: code=%d", rec2.Code)
	}
}

// Without a configured token, /status is anonymous but must NOT leak the build
// version (fingerprinting defense).
func TestStatusAnonymousOmitsVersion(t *testing.T) {
	h := New(&okBackend{}, nil, nil, "v1.2.3", "").Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status: code=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "v1.2.3") || strings.Contains(rec.Body.String(), "\"version\"") {
		t.Fatalf("anonymous /status must omit version, got %s", rec.Body.String())
	}
}

// With a token configured, /status requires it; a valid token unlocks version.
func TestStatusTokenGate(t *testing.T) {
	h := New(&okBackend{}, nil, nil, "v9", "s3cr3t").Handler()

	// No / wrong token => 401.
	for _, auth := range []string{"", "Bearer nope", "s3cr3t"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/status", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth=%q: want 401, got %d", auth, rec.Code)
		}
	}

	// Correct bearer token => 200 with version present.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	req.Header.Set("Authorization", "Bearer s3cr3t")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "v9") {
		t.Fatalf("valid token: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
