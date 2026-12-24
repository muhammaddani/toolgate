package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/muhammaddani/toolgate/internal/api"
)

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

func TestProtect(t *testing.T) {
	cases := []struct {
		name, host, origin string
		loopbackOnly       bool
		want               int
	}{
		{"local client", "127.0.0.1:8787", "", true, 200},
		{"local dashboard", "localhost:8787", "http://localhost:8787", true, 200},
		{"cross-origin POST", "127.0.0.1:8787", "https://evil.test", true, 403},
		{"cross-origin POST with tokens", "gate.example", "https://evil.test", false, 403},
		{"DNS rebinding", "evil.test:8787", "http://evil.test:8787", true, 403},
		{"public host with tokens", "gate.example", "https://gate.example", false, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Host = c.host
			if c.origin != "" {
				req.Header.Set("Origin", c.origin)
			}
			rec := httptest.NewRecorder()
			api.Protect(okHandler, c.loopbackOnly).ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("got %d, want %d", rec.Code, c.want)
			}
		})
	}
}

func TestBearerTokenNotAcceptedInURL(t *testing.T) {
	rec := httptest.NewRecorder()
	api.RequireBearer("tok", okHandler).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/events?token=tok", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rec.Code)
	}
}
