// Package api serves the embedded real-time HITL Approval & Audit Dashboard and REST/SSE endpoints.
package api

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/policy"
)

//go:embed ui/index.html
var uiFS embed.FS

// Server exposes the HITL dashboard, approval actions, SSE stream, and audit verifier.
type Server struct {
	engine   *policy.Engine
	audit    *audit.Store
	hitl     *hitl.Manager
	apiToken string
	mux      *http.ServeMux
}

// NewServer constructs an HTTP handler for the toolgate control plane.
// Passing a non-empty apiToken protects all /api/* control endpoints with constant-time Bearer auth.
func NewServer(engine *policy.Engine, store *audit.Store, manager *hitl.Manager, apiToken ...string) *Server {
	tok := ""
	if len(apiToken) > 0 {
		tok = strings.TrimSpace(apiToken[0])
	}
	s := &Server{
		engine:   engine,
		audit:    store,
		hitl:     manager,
		apiToken: tok,
		mux:      http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/health", s.handleHealth)
	s.mux.HandleFunc("/api/status", s.requireAuth(s.handleStatus))
	s.mux.HandleFunc("/api/approvals", s.requireAuth(s.handleApprovals))
	s.mux.HandleFunc("/api/approvals/", s.requireAuth(s.handleApprovalDecision))
	s.mux.HandleFunc("/api/events", s.requireAuth(s.handleSSE))
	s.mux.HandleFunc("/api/audit", s.requireAuth(s.handleAuditList))
	s.mux.HandleFunc("/api/audit/verify", s.requireAuth(s.handleAuditVerify))
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	if s.apiToken == "" {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		provided := ""
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		} else if q := r.URL.Query().Get("token"); q != "" {
			provided = q
		}
		if len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), []byte(s.apiToken)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="toolgate"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: valid API token required"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	cfg := s.engine.Config()
	verifyRes, _ := s.audit.VerifyChain()
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":            cfg.Mode,
		"fail_closed":     cfg.FailClosed,
		"default_action":  cfg.DefaultAction,
		"pinning_enabled": cfg.Pinning.Enabled,
		"dlp_enabled":     cfg.DLP.Enabled,
		"injection_guard": cfg.InjectionGuard.Enabled,
		"rules_count":     len(cfg.Rules),
		"pending_count":   len(s.hitl.ListPending()),
		"audit_chain":     verifyRes,
	})
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pending": s.hitl.ListPending(),
	})
}

func (s *Server) handleApprovalDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/approvals/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || (parts[1] != "approve" && parts[1] != "deny") {
		http.Error(w, "expected /api/approvals/{id}/approve or /deny", http.StatusBadRequest)
		return
	}
	id, action := parts[0], parts[1]

	var body struct {
		Reviewer string `json:"reviewer"`
		Note     string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	req, err := s.hitl.Decide(id, action == "approve", body.Reviewer, body.Note)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsub := s.hitl.Subscribe()
	defer unsub()

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"ready\"}\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case req := <-ch:
			b, _ := json.Marshal(req)
			_, _ = fmt.Fprintf(w, "event: approval\ndata: %s\n\n", b)
			flusher.Flush()
		}
	}
}

func (s *Server) handleAuditList(w http.ResponseWriter, _ *http.Request) {
	events, err := s.audit.List(100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, _ *http.Request) {
	res, err := s.audit.VerifyChain()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
