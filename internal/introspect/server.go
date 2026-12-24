// Package introspect exposes read-only MCP tools for inspecting a toolgate deployment.
//
// It never executes upstream tools, approves calls, or writes files, and it reads only the
// policy and audit paths fixed by the operator at startup.
package introspect

import (
	"context"
	"fmt"
	"regexp"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/policy"
)

const (
	defaultRecent = 20
	maxRecent     = 100
)

// safeLabel matches identifiers that can be echoed to a model. Tool and rule names in the
// audit log may originate from an untrusted agent, so anything else is withheld.
var safeLabel = regexp.MustCompile(`^[A-Za-z0-9_.:/*-]{1,128}$`)

type server struct {
	engine    *policy.Engine
	auditPath string
}

// NewServer builds the MCP server for a loaded policy and an audit database path.
func NewServer(engine *policy.Engine, auditPath, version string) *mcp.Server {
	s := &server{engine: engine, auditPath: auditPath}
	srv := mcp.NewServer(&mcp.Implementation{Name: "toolgate", Version: version}, nil)

	// All hints are explicit: the MCP defaults for destructive and open-world are true.
	readOnly := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: new(false),
		IdempotentHint:  true,
		OpenWorldHint:   new(false),
	}

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "policy_test",
		Description: "Check whether the toolgate policy would allow, deny, or require human approval for a tool call. Does not execute the call.",
		Annotations: readOnly,
	}, s.policyTest)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "policy_summary",
		Description: "List the active toolgate policy: enforcement mode, default action, enabled guards, and the ordered rules.",
		Annotations: readOnly,
	}, s.policySummary)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "audit_verify",
		Description: "Verify the SHA-256 hash chain of the toolgate audit log and report whether it is intact.",
		Annotations: readOnly,
	}, s.auditVerify)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "audit_recent",
		Description: "List recent toolgate security decisions, newest first. Call arguments and agent identities are not included.",
		Annotations: readOnly,
	}, s.auditRecent)

	return srv
}

type policyTestInput struct {
	Tool      string         `json:"tool" jsonschema:"name of the tool to evaluate, including any server prefix"`
	Arguments map[string]any `json:"arguments,omitempty" jsonschema:"arguments the call would use"`
}

type policyTestOutput struct {
	Action string `json:"action" jsonschema:"allow, deny, or require_approval"`
	RuleID string `json:"rule_id"`
	Risk   string `json:"risk"`
	Reason string `json:"reason"`
	Mode   string `json:"mode" jsonschema:"enforce, or audit-only when decisions are logged but not applied"`
	Note   string `json:"note"`
}

func (s *server) policyTest(_ context.Context, _ *mcp.CallToolRequest, in policyTestInput) (*mcp.CallToolResult, policyTestOutput, error) {
	if in.Tool == "" {
		return nil, policyTestOutput{}, fmt.Errorf("tool must not be empty")
	}
	d := s.engine.Evaluate(in.Tool, in.Arguments)
	return nil, policyTestOutput{
		Action: string(d.Action),
		RuleID: d.RuleID,
		Risk:   string(d.Risk),
		Reason: d.Reason,
		Mode:   s.engine.Config().Mode,
		Note:   "Policy rules only. Pinning, rate limits, and DLP can still block the real call.",
	}, nil
}

type noInput struct{}

type ruleSummary struct {
	ID     string `json:"id"`
	Tool   string `json:"tool"`
	Action string `json:"action"`
	Risk   string `json:"risk"`
	// ArgumentConditions is a count: publishing the patterns would help an agent evade them.
	ArgumentConditions int `json:"argument_conditions" jsonschema:"number of argument patterns that must also match"`
}

type policySummaryOutput struct {
	Mode           string        `json:"mode"`
	DefaultAction  string        `json:"default_action"`
	Pinning        bool          `json:"pinning_enabled"`
	DLP            bool          `json:"dlp_enabled"`
	InjectionGuard bool          `json:"injection_guard_enabled"`
	Rules          []ruleSummary `json:"rules"`
}

func (s *server) policySummary(_ context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, policySummaryOutput, error) {
	cfg := s.engine.Config()
	out := policySummaryOutput{
		Mode:           cfg.Mode,
		DefaultAction:  string(cfg.DefaultAction),
		Pinning:        cfg.Pinning.Enabled,
		DLP:            cfg.DLP.Enabled,
		InjectionGuard: cfg.InjectionGuard.Enabled,
		Rules:          make([]ruleSummary, 0, len(cfg.Rules)),
	}
	for _, r := range cfg.Rules {
		out.Rules = append(out.Rules, ruleSummary{
			ID: r.ID, Tool: r.Tool, Action: string(r.Action), Risk: string(r.Risk),
			ArgumentConditions: len(r.MatchArgs),
		})
	}
	return nil, out, nil
}

func (s *server) auditVerify(_ context.Context, _ *mcp.CallToolRequest, _ noInput) (*mcp.CallToolResult, audit.VerifyResult, error) {
	store, err := audit.OpenReadOnly(s.auditPath)
	if err != nil {
		return nil, audit.VerifyResult{}, err
	}
	defer store.Close()
	res, err := store.VerifyChain()
	return nil, res, err
}

type auditRecentInput struct {
	Limit int `json:"limit,omitempty" jsonschema:"number of events to return, 1 to 100 (default 20)"`
}

type auditEntry struct {
	Seq       int64  `json:"seq"`
	Timestamp string `json:"timestamp"`
	Tool      string `json:"tool"`
	Decision  string `json:"decision"`
	RuleID    string `json:"rule_id"`
	Risk      string `json:"risk"`
}

type auditRecentOutput struct {
	Events []auditEntry `json:"events"`
}

func (s *server) auditRecent(_ context.Context, _ *mcp.CallToolRequest, in auditRecentInput) (*mcp.CallToolResult, auditRecentOutput, error) {
	limit := in.Limit
	if limit <= 0 {
		limit = defaultRecent
	}
	store, err := audit.OpenReadOnly(s.auditPath)
	if err != nil {
		return nil, auditRecentOutput{}, err
	}
	defer store.Close()
	events, err := store.List(min(limit, maxRecent))
	if err != nil {
		return nil, auditRecentOutput{}, err
	}
	out := auditRecentOutput{Events: make([]auditEntry, 0, len(events))}
	for _, ev := range events {
		out.Events = append(out.Events, auditEntry{
			Seq: ev.Seq, Timestamp: label(ev.Timestamp), Tool: label(ev.ToolName),
			Decision: label(ev.Decision), RuleID: label(ev.RuleID), Risk: label(ev.Risk),
		})
	}
	return nil, out, nil
}

func label(s string) string {
	if s == "" || safeLabel.MatchString(s) {
		return s
	}
	return "[withheld: unsafe characters]"
}
