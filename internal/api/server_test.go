package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/muhammaddani/toolgate/internal/api"
	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/policy"
)

func TestDashboardAPIRequiresBearerTokenWhenConfigured(t *testing.T) {
	engine, err := policy.Parse([]byte("version: 1\nmode: enforce\ndefault_action: deny\n"))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	store, err := audit.Open(":memory:")
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer store.Close()

	srv := api.NewServer(engine, store, hitl.NewManager(""), "super-secret-ops-token")

	// Health stays open
	recHealth := httptest.NewRecorder()
	srv.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", recHealth.Code)
	}

	// Missing token -> 401
	recNoAuth := httptest.NewRecorder()
	srv.ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recNoAuth.Code)
	}

	// Wrong token -> 401
	reqBad := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", recBad.Code)
	}

	// Valid Bearer token -> 200
	reqOK := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	reqOK.Header.Set("Authorization", "Bearer super-secret-ops-token")
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer token, got %d", recOK.Code)
	}
}
