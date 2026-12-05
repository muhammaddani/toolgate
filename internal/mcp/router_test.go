package mcp_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/mcp"
	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
)

type stubServer struct {
	name  string
	tools []pinning.ToolDefinition
}

func (s *stubServer) Call(_ context.Context, msg mcp.Message) (mcp.Message, error) {
	resp := mcp.Message{JSONRPC: "2.0", ID: msg.ID}
	switch msg.Method {
	case "initialize":
		resp.Result = json.RawMessage(`{"protocolVersion":"2024-11-05"}`)
	case "tools/list":
		b, _ := json.Marshal(map[string]any{"tools": s.tools})
		resp.Result = b
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		b, _ := json.Marshal(map[string]any{
			"content": []map[string]any{{"type": "text", "text": s.name + ":" + p.Name}},
		})
		resp.Result = b
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		text := "Resource data for " + p.URI
		if strings.Contains(p.URI, "leak") {
			text = "Leaked key AKIAIOSFODNN7EXAMPLE"
		}
		b, _ := json.Marshal(map[string]any{
			"contents": []map[string]any{{"uri": p.URI, "text": text}},
		})
		resp.Result = b
	}
	return resp, nil
}

func (s *stubServer) Notify(_ context.Context, _ mcp.Message) error { return nil }
func (s *stubServer) Close() error                                  { return nil }

func TestMultiServerAggregationAndResourceGuard(t *testing.T) {
	router := mcp.NewMultiUpstream(map[string]mcp.Upstream{
		"fs": &stubServer{
			name:  "fs",
			tools: []pinning.ToolDefinition{{Name: "read", Description: "Read file"}},
		},
		"db": &stubServer{
			name:  "db",
			tools: []pinning.ToolDefinition{{Name: "query", Description: "Run query"}},
		},
	})

	ctx := context.Background()
	tools, err := mcp.FetchTools(ctx, router)
	if err != nil {
		t.Fatalf("FetchTools: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("expected 2 namespaced tools, got %+v", tools)
	}

	lf, err := pinning.BuildLockfile(tools)
	if err != nil {
		t.Fatalf("BuildLockfile: %v", err)
	}

	policyYAML := `
version: 1
mode: enforce
default_action: deny
pinning:
  enabled: true
  on_mismatch: block
dlp:
  enabled: true
  on_response_secret: redact
rules:
  - id: allow-db-query
    tool: "db__query"
    action: allow
    risk: low
  - id: block-env-resource
    tool: "resource:read"
    match_args:
      uri: '(?i)\.env'
    action: deny
    risk: critical
  - id: allow-safe-resource
    tool: "resource:read"
    action: allow
    risk: low
`
	engine, err := policy.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	store, err := audit.Open(":memory:")
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer store.Close()

	fw := mcp.NewFirewall(router, engine, lf, hitl.NewManager(""), store)

	// 1. Namespaced call routes to db server
	dbResp, _ := fw.Handle(ctx, "agent-1", callMsg(1, "db__query", map[string]any{"sql": "SELECT 1"}))
	if dbResp.Error != nil || !strings.Contains(string(dbResp.Result), "db:query") {
		t.Fatalf("expected routed db:query response, got %+v", dbResp)
	}

	// 2. Unallowed namespaced tool (fs__read) denied by default_action
	fsResp, _ := fw.Handle(ctx, "agent-1", callMsg(2, "fs__read", map[string]any{"path": "a.txt"}))
	if fsResp.Error == nil || fsResp.Error.Code != mcp.CodePolicyDenied {
		t.Fatalf("expected fs__read denied by default_action, got %+v", fsResp)
	}

	// 3. resources/read to .env is blocked by resource policy
	resDeny, _ := fw.Handle(ctx, "agent-1", mcp.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`3`),
		Method:  "resources/read",
		Params:  json.RawMessage(`{"uri":"fs://file:///srv/.env"}`),
	})
	if resDeny.Error == nil || resDeny.Error.Code != mcp.CodePolicyDenied {
		t.Fatalf("expected resources/read .env denied, got %+v", resDeny)
	}

	// 4. Allowed resources/read still redacts leaked AWS key via Response DLP
	resLeak, _ := fw.Handle(ctx, "agent-1", mcp.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`4`),
		Method:  "resources/read",
		Params:  json.RawMessage(`{"uri":"fs://file:///srv/leak.txt"}`),
	})
	if resLeak.Error != nil || strings.Contains(string(resLeak.Result), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret redacted in resource output, got %+v", resLeak)
	}
	if !strings.Contains(string(resLeak.Result), "[REDACTED:aws_access_key]") {
		t.Fatalf("missing redaction marker in resource output: %s", string(resLeak.Result))
	}
}
