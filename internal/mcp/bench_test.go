package mcp_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/muhammaddani/toolgate/internal/dlp"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/mcp"
	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
)

const benchPolicyYAML = `
version: 1
mode: enforce
default_action: deny
pinning:
  enabled: true
  on_mismatch: block
dlp:
  enabled: true
  check_entropy: true
  entropy_threshold: 4.5
  on_request_secret: block
  on_response_secret: redact
injection_guard:
  enabled: true
  on_response_injection: quarantine
rate_limits:
  default:
    requests_per_minute: 10000000
rules:
  - id: block-env
    tool: "fs_read"
    match_args:
      path: '(?i)\.env'
    action: deny
    risk: critical
  - id: allow-fs
    tool: "fs_read"
    action: allow
    risk: low
`

type noopUpstream struct {
	res json.RawMessage
}

func (n *noopUpstream) Call(_ context.Context, msg mcp.Message) (mcp.Message, error) {
	return mcp.Message{JSONRPC: "2.0", ID: msg.ID, Result: n.res}, nil
}
func (n *noopUpstream) Notify(_ context.Context, _ mcp.Message) error { return nil }
func (n *noopUpstream) Close() error                                  { return nil }

func BenchmarkPolicyEvaluate(b *testing.B) {
	engine, err := policy.Parse([]byte(benchPolicyYAML))
	if err != nil {
		b.Fatal(err)
	}
	args := map[string]any{"path": "/workspace/docs/architecture.md"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = engine.Evaluate("fs_read", args)
	}
}

func BenchmarkDLPScanAndRedact(b *testing.B) {
	scanner := dlp.NewScanner(true, 4.5)
	sample := "Workspace config: host=db.internal user=readonly note=normal_operational_summary"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = scanner.Redact(sample)
	}
}

func BenchmarkFirewallAllowPath(b *testing.B) {
	engine, _ := policy.Parse([]byte(benchPolicyYAML))
	lf, _ := pinning.BuildLockfile([]pinning.ToolDefinition{
		{Name: "fs_read", Description: "Read file"},
	})
	up := &noopUpstream{
		res: json.RawMessage(`{"content":[{"type":"text","text":"Quarterly engineering summary looks clean."}]}`),
	}
	// Pass nil audit store to benchmark pure in-memory firewall overhead
	fw := mcp.NewFirewall(up, engine, lf, hitl.NewManager(""), nil)
	msg := callMsg(1, "fs_read", map[string]any{"path": "README.md"})
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, _ := fw.Handle(ctx, "bench-agent", msg)
		if resp.Error != nil {
			b.Fatalf("unexpected error: %+v", resp.Error)
		}
	}
}

func BenchmarkFirewallDenyPath(b *testing.B) {
	engine, _ := policy.Parse([]byte(benchPolicyYAML))
	lf, _ := pinning.BuildLockfile([]pinning.ToolDefinition{
		{Name: "fs_read", Description: "Read file"},
	})
	up := &noopUpstream{res: json.RawMessage(`{}`)}
	fw := mcp.NewFirewall(up, engine, lf, hitl.NewManager(""), nil)
	msg := callMsg(1, "fs_read", map[string]any{"path": "/srv/.env"})
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, _ := fw.Handle(ctx, "bench-agent", msg)
		if resp.Error == nil {
			b.Fatal("expected deny error")
		}
	}
}
