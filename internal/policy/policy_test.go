package policy

import (
	"testing"
	"time"
)

func TestPolicyEvaluateAndFailClosed(t *testing.T) {
	yamlCfg := `
version: 1
mode: enforce
default_action: deny
hitl:
  default_ttl_seconds: 45
rules:
  - id: block-env
    tool: "fs_*"
    match_args:
      path: '(?i)\.env'
    action: deny
    risk: critical
    reason: "no env access"
  - id: approve-delete
    tool: "db_query"
    match_args:
      sql: '(?i)^\s*DELETE\b'
    action: require_approval
    approval_ttl_seconds: 90
    risk: high
  - id: allow-select
    tool: "db_query"
    match_args:
      sql: '(?i)^\s*SELECT\b'
    action: allow
    risk: low
`
	engine, err := Parse([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	tests := []struct {
		name       string
		tool       string
		args       map[string]any
		wantAction Action
		wantRule   string
		wantTTL    time.Duration
	}{
		{
			name:       "deny env file read",
			tool:       "fs_read",
			args:       map[string]any{"path": "/app/.env.production"},
			wantAction: ActionDeny,
			wantRule:   "block-env",
			wantTTL:    45 * time.Second,
		},
		{
			name:       "require approval for SQL DELETE",
			tool:       "db_query",
			args:       map[string]any{"sql": "DELETE FROM sessions WHERE id = 1"},
			wantAction: ActionRequireApproval,
			wantRule:   "approve-delete",
			wantTTL:    90 * time.Second,
		},
		{
			name:       "allow SQL SELECT",
			tool:       "db_query",
			args:       map[string]any{"sql": "SELECT id FROM users LIMIT 5"},
			wantAction: ActionAllow,
			wantRule:   "allow-select",
			wantTTL:    45 * time.Second,
		},
		{
			name:       "zero-trust default deny for unknown tool",
			tool:       "shell_exec",
			args:       map[string]any{"cmd": "whoami"},
			wantAction: ActionDeny,
			wantRule:   "default",
			wantTTL:    45 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := engine.Evaluate(tc.tool, tc.args)
			if got.Action != tc.wantAction || got.RuleID != tc.wantRule || got.ApprovalTTL != tc.wantTTL {
				t.Fatalf("got %+v, want action=%s rule=%s ttl=%s", got, tc.wantAction, tc.wantRule, tc.wantTTL)
			}
		})
	}
}

func TestInvalidPolicyFailsClosed(t *testing.T) {
	badRegex := `
version: 1
rules:
  - id: broken
    tool: "db_*"
    match_args:
      sql: "[unclosed"
    action: deny
`
	if _, err := Parse([]byte(badRegex)); err == nil {
		t.Fatal("expected error for invalid regex, got nil")
	}
}
