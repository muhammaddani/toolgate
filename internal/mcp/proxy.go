// Package mcp implements the Zero-Trust MCP JSON-RPC 2.0 security proxy (stdio & Streamable HTTP).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/dlp"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/inspector"
	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
	"github.com/muhammaddani/toolgate/internal/ratelimit"
)

// Security-specific JSON-RPC 2.0 error codes.
const (
	CodePinViolation = -32010
	CodePolicyDenied = -32020
	CodeDLPBlocked   = -32021
	CodeHITLDenied   = -32022
	CodeRateLimited  = -32029
	CodeInternal     = -32603
)

// Message represents a JSON-RPC 2.0 request, notification, or response.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Upstream abstracts communication with a downstream/upstream MCP server.
type Upstream interface {
	Call(ctx context.Context, msg Message) (Message, error)
	Notify(ctx context.Context, msg Message) error
	Close() error
}

// StdioUpstream spawns an MCP server subprocess and multiplexes JSON-RPC over stdio.
type StdioUpstream struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	writeMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan Message
	nextID    atomic.Int64
	done      chan struct{}
	readErr   error
}

// NewStdioUpstream starts an upstream MCP server command.
func NewStdioUpstream(ctx context.Context, command string, args ...string) (*StdioUpstream, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start upstream %q: %w", command, err)
	}

	u := &StdioUpstream{
		cmd:     cmd,
		stdin:   stdin,
		pending: make(map[string]chan Message),
		done:    make(chan struct{}),
	}
	go u.readLoop(stdout)
	return u, nil
}

func (u *StdioUpstream) readLoop(r io.Reader) {
	defer close(u.done)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg Message
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}
		if len(msg.ID) == 0 {
			continue
		}
		key := string(msg.ID)
		u.pendingMu.Lock()
		ch, ok := u.pending[key]
		if ok {
			delete(u.pending, key)
		}
		u.pendingMu.Unlock()
		if ok {
			ch <- msg
		}
	}
	u.readErr = scanner.Err()
}

// Call sends a JSON-RPC request to the subprocess and waits for the correlated response.
func (u *StdioUpstream) Call(ctx context.Context, msg Message) (Message, error) {
	if msg.JSONRPC == "" {
		msg.JSONRPC = "2.0"
	}
	origID := msg.ID
	internalID := json.RawMessage(fmt.Sprintf(`"tg-%d"`, u.nextID.Add(1)))
	msg.ID = internalID
	key := string(internalID)

	ch := make(chan Message, 1)
	u.pendingMu.Lock()
	u.pending[key] = ch
	u.pendingMu.Unlock()

	defer func() {
		u.pendingMu.Lock()
		delete(u.pending, key)
		u.pendingMu.Unlock()
	}()

	if err := u.writeLine(msg); err != nil {
		return Message{}, err
	}

	select {
	case resp := <-ch:
		resp.ID = origID
		return resp, nil
	case <-u.done:
		return Message{}, fmt.Errorf("upstream closed before responding: %w", u.readErr)
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

// Notify sends a JSON-RPC notification without expecting a response.
func (u *StdioUpstream) Notify(_ context.Context, msg Message) error {
	if msg.JSONRPC == "" {
		msg.JSONRPC = "2.0"
	}
	msg.ID = nil
	return u.writeLine(msg)
}

func (u *StdioUpstream) writeLine(msg Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	_, err = u.stdin.Write(b)
	return err
}

// Close terminates the upstream subprocess cleanly.
func (u *StdioUpstream) Close() error {
	_ = u.stdin.Close()
	if u.cmd.Process != nil {
		_ = u.cmd.Process.Kill()
	}
	_ = u.cmd.Wait()
	return nil
}

// HTTPUpstream forwards MCP JSON-RPC calls over Streamable HTTP POST.
type HTTPUpstream struct {
	URL    string
	Client *http.Client
}

// Call posts a JSON-RPC request to an HTTP MCP server.
func (h *HTTPUpstream) Call(ctx context.Context, msg Message) (Message, error) {
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return Message{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(b))
	if err != nil {
		return Message{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Message{}, err
	}
	defer resp.Body.Close()

	var out Message
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Message{}, fmt.Errorf("decode HTTP MCP response: %w", err)
	}
	return out, nil
}

// Notify posts a JSON-RPC notification to an HTTP MCP server.
func (h *HTTPUpstream) Notify(ctx context.Context, msg Message) error {
	_, err := h.Call(ctx, msg)
	return err
}

// Close is a no-op for HTTPUpstream.
func (h *HTTPUpstream) Close() error { return nil }

// Firewall enforces pinning, rate limits, DLP, Policy-as-Code, HITL, injection inspection, and audit logging.
type Firewall struct {
	upstream Upstream
	engine   *policy.Engine
	lockfile *pinning.Lockfile
	dlp      *dlp.Scanner
	limiter  *ratelimit.Limiter
	hitl     *hitl.Manager
	audit    *audit.Store

	toolMu       sync.RWMutex
	blockedTools map[string]string // toolName -> violation reason
}

// NewFirewall wires all security subsystems around an Upstream MCP server.
func NewFirewall(
	upstream Upstream,
	engine *policy.Engine,
	lockfile *pinning.Lockfile,
	hitlMgr *hitl.Manager,
	auditStore *audit.Store,
) *Firewall {
	cfg := engine.Config()
	toolLimits := make(map[string]int, len(cfg.RateLimits.Tools))
	for name, rule := range cfg.RateLimits.Tools {
		toolLimits[name] = rule.RequestsPerMinute
	}
	return &Firewall{
		upstream:     upstream,
		engine:       engine,
		lockfile:     lockfile,
		dlp:          dlp.NewScanner(cfg.DLP.CheckEntropy, cfg.DLP.EntropyThreshold),
		limiter:      ratelimit.New(cfg.RateLimits.Default.RequestsPerMinute, toolLimits),
		hitl:         hitlMgr,
		audit:        auditStore,
		blockedTools: make(map[string]string),
	}
}

// Handle intercepts one MCP JSON-RPC message and returns the security-enforced response.
func (f *Firewall) Handle(ctx context.Context, agentID string, msg Message) (Message, bool) {
	if msg.JSONRPC == "" {
		msg.JSONRPC = "2.0"
	}
	if len(msg.ID) == 0 {
		_ = f.upstream.Notify(ctx, msg)
		return Message{}, false
	}

	switch msg.Method {
	case "tools/list":
		return f.handleToolsList(ctx, agentID, msg), true
	case "tools/call":
		return f.handleToolsCall(ctx, agentID, msg), true
	case "resources/read":
		return f.handleResourceRead(ctx, agentID, msg), true
	default:
		resp, err := f.upstream.Call(ctx, msg)
		if err != nil {
			return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream error: %v", err), nil), true
		}
		return resp, true
	}
}

func (f *Firewall) handleToolsList(ctx context.Context, agentID string, msg Message) Message {
	resp, err := f.upstream.Call(ctx, msg)
	if err != nil {
		return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream tools/list failed: %v", err), nil)
	}
	if resp.Error != nil {
		return resp
	}

	cfg := f.engine.Config()
	if !cfg.Pinning.Enabled && !cfg.Pinning.BlockPoisonedDescriptions {
		return resp
	}

	var listResult struct {
		Tools []pinning.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(resp.Result, &listResult); err != nil {
		return resp
	}

	var lf *pinning.Lockfile
	if cfg.Pinning.Enabled {
		lf = f.lockfile
	}
	issues := pinning.Verify(lf, listResult.Tools, cfg.Pinning.BlockPoisonedDescriptions)

	blockedMap := make(map[string]string)
	for _, issue := range issues {
		blockedMap[issue.ToolName] = issue.Detail
		f.recordAudit(audit.Event{
			AgentID:  agentID,
			ToolName: issue.ToolName,
			Decision: "PIN_VIOLATION",
			RuleID:   "pinning/" + issue.Kind,
			Risk:     string(policy.RiskCritical),
			Reason:   issue.Detail,
		})
	}

	f.toolMu.Lock()
	f.blockedTools = blockedMap
	f.toolMu.Unlock()

	if len(blockedMap) > 0 && cfg.Mode == "enforce" && cfg.Pinning.OnMismatch == "block" {
		safeTools := make([]pinning.ToolDefinition, 0, len(listResult.Tools))
		for _, t := range listResult.Tools {
			if _, bad := blockedMap[t.Name]; !bad {
				safeTools = append(safeTools, t)
			}
		}
		filteredBytes, err := json.Marshal(map[string]any{"tools": safeTools})
		if err == nil {
			resp.Result = filteredBytes
		}
	}
	return resp
}

func (f *Firewall) handleToolsCall(ctx context.Context, agentID string, msg Message) Message {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.Name == "" {
		return errorResponse(msg.ID, -32602, "invalid tools/call params", nil)
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}

	cfg := f.engine.Config()
	enforce := cfg.Mode == "enforce"

	// Redact arguments early for safe audit logging
	redactedVal, dlpMatches := f.dlp.ScanAndRedactValue(params.Arguments)
	redactedArgs, _ := redactedVal.(map[string]any)
	redactedArgsJSONBytes, _ := json.Marshal(redactedArgs)
	redactedArgsJSON := string(redactedArgsJSONBytes)

	// Stage 1: Tool Pinning & Poisoning Check
	if cfg.Pinning.Enabled {
		if reason := f.checkToolPin(params.Name); reason != "" {
			f.recordAudit(audit.Event{
				AgentID:      agentID,
				ToolName:     params.Name,
				ArgsRedacted: redactedArgsJSON,
				Decision:     "PIN_VIOLATION",
				RuleID:       "pinning",
				Risk:         string(policy.RiskCritical),
				Reason:       reason,
			})
			if enforce && cfg.Pinning.OnMismatch == "block" {
				return errorResponse(msg.ID, CodePinViolation, "Blocked by toolgate pinning: "+reason, nil)
			}
		}
	}

	// Stage 2: Sliding-Window Rate Limit
	if allowed, _ := f.limiter.Allow(agentID, params.Name); !allowed {
		reason := fmt.Sprintf("rate limit exceeded for tool %q", params.Name)
		f.recordAudit(audit.Event{
			AgentID:      agentID,
			ToolName:     params.Name,
			ArgsRedacted: redactedArgsJSON,
			Decision:     "RATE_LIMITED",
			RuleID:       "rate_limit",
			Risk:         string(policy.RiskMedium),
			Reason:       reason,
		})
		if enforce {
			return errorResponse(msg.ID, CodeRateLimited, "Blocked by toolgate: "+reason, nil)
		}
	}

	// Stage 3: Request DLP Check
	forwardArgs := params.Arguments
	if cfg.DLP.Enabled && len(dlpMatches) > 0 {
		types := make([]string, 0, len(dlpMatches))
		for _, m := range dlpMatches {
			types = append(types, m.Type)
		}
		reason := fmt.Sprintf("sensitive secret/PII detected in tool arguments (%s)", strings.Join(types, ", "))
		if cfg.DLP.OnRequestSecret == "block" {
			f.recordAudit(audit.Event{
				AgentID:      agentID,
				ToolName:     params.Name,
				ArgsRedacted: redactedArgsJSON,
				Decision:     "DLP_BLOCKED",
				RuleID:       "dlp/request",
				Risk:         string(policy.RiskCritical),
				Reason:       reason,
			})
			if enforce {
				return errorResponse(msg.ID, CodeDLPBlocked, "Blocked by toolgate DLP: "+reason, nil)
			}
		} else if cfg.DLP.OnRequestSecret == "redact" {
			forwardArgs = redactedArgs
		}
	}

	// Stage 4: Policy-as-Code Evaluation
	decision := f.engine.Evaluate(params.Name, forwardArgs)
	reviewer := ""
	switch decision.Action {
	case policy.ActionDeny:
		f.recordAudit(audit.Event{
			AgentID:      agentID,
			ToolName:     params.Name,
			ArgsRedacted: redactedArgsJSON,
			Decision:     "DENY",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reason:       decision.Reason,
		})
		if enforce {
			return errorResponse(msg.ID, CodePolicyDenied, "Blocked by toolgate policy: "+decision.Reason, map[string]any{
				"rule_id": decision.RuleID,
				"risk":    decision.Risk,
			})
		}

	case policy.ActionRequireApproval:
		f.recordAudit(audit.Event{
			AgentID:      agentID,
			ToolName:     params.Name,
			ArgsRedacted: redactedArgsJSON,
			Decision:     "REQUIRE_APPROVAL",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reason:       decision.Reason,
		})
		if enforce {
			if f.hitl == nil {
				return errorResponse(msg.ID, CodeHITLDenied, "Blocked by toolgate: HITL manager unavailable (fail-closed)", nil)
			}
			res := f.hitl.RequestApproval(ctx, hitl.Request{
				AgentID:      agentID,
				ToolName:     params.Name,
				ArgsRedacted: redactedArgsJSON,
				RuleID:       decision.RuleID,
				Risk:         string(decision.Risk),
				Reason:       decision.Reason,
			}, decision.ApprovalTTL)

			reviewer = res.Reviewer
			f.recordAudit(audit.Event{
				AgentID:      agentID,
				ToolName:     params.Name,
				ArgsRedacted: redactedArgsJSON,
				Decision:     string(res.Status),
				RuleID:       decision.RuleID,
				Risk:         string(decision.Risk),
				Reviewer:     res.Reviewer,
				Reason:       res.DecisionNote,
			})
			if res.Status != hitl.StatusApproved {
				return errorResponse(msg.ID, CodeHITLDenied, fmt.Sprintf("Blocked by toolgate HITL (%s): %s", res.Status, res.DecisionNote), nil)
			}
		}
	}

	// Rebuild params if arguments were redacted
	forwardParams, _ := json.Marshal(map[string]any{
		"name":      params.Name,
		"arguments": forwardArgs,
	})
	forwardMsg := msg
	forwardMsg.Params = forwardParams

	// Stage 5: Execute upstream MCP tool
	resp, err := f.upstream.Call(ctx, forwardMsg)
	if err != nil {
		return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream tools/call failed: %v", err), nil)
	}
	if resp.Error != nil {
		return resp
	}

	// Stage 6: Response DLP & Indirect Prompt Injection Inspection
	resp, finalDecision, finalNote := f.inspectResponse(resp, cfg)
	f.recordAudit(audit.Event{
		AgentID:      agentID,
		ToolName:     params.Name,
		ArgsRedacted: redactedArgsJSON,
		Decision:     finalDecision,
		RuleID:       decision.RuleID,
		Risk:         string(decision.Risk),
		Reviewer:     reviewer,
		Reason:       finalNote,
	})
	return resp
}

func (f *Firewall) handleResourceRead(ctx context.Context, agentID string, msg Message) Message {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.URI == "" {
		return errorResponse(msg.ID, -32602, "invalid resources/read params", nil)
	}

	cfg := f.engine.Config()
	enforce := cfg.Mode == "enforce"
	args := map[string]any{"uri": params.URI}
	redactedVal, _ := f.dlp.ScanAndRedactValue(args)
	redactedBytes, _ := json.Marshal(redactedVal)
	redactedArgsJSON := string(redactedBytes)

	if allowed, _ := f.limiter.Allow(agentID, "resource:read"); !allowed {
		reason := "rate limit exceeded for resources/read"
		f.recordAudit(audit.Event{
			AgentID:      agentID,
			ToolName:     "resource:read",
			ArgsRedacted: redactedArgsJSON,
			Decision:     "RATE_LIMITED",
			RuleID:       "rate_limit",
			Risk:         string(policy.RiskMedium),
			Reason:       reason,
		})
		if enforce {
			return errorResponse(msg.ID, CodeRateLimited, "Blocked by toolgate: "+reason, nil)
		}
	}

	decision := f.engine.Evaluate("resource:read", args)
	reviewer := ""
	switch decision.Action {
	case policy.ActionDeny:
		f.recordAudit(audit.Event{
			AgentID:      agentID,
			ToolName:     "resource:read",
			ArgsRedacted: redactedArgsJSON,
			Decision:     "DENY",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reason:       decision.Reason,
		})
		if enforce {
			return errorResponse(msg.ID, CodePolicyDenied, "Blocked by toolgate resource policy: "+decision.Reason, nil)
		}
	case policy.ActionRequireApproval:
		f.recordAudit(audit.Event{
			AgentID:      agentID,
			ToolName:     "resource:read",
			ArgsRedacted: redactedArgsJSON,
			Decision:     "REQUIRE_APPROVAL",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reason:       decision.Reason,
		})
		if enforce {
			if f.hitl == nil {
				return errorResponse(msg.ID, CodeHITLDenied, "Blocked by toolgate: HITL manager unavailable", nil)
			}
			res := f.hitl.RequestApproval(ctx, hitl.Request{
				AgentID:      agentID,
				ToolName:     "resource:read",
				ArgsRedacted: redactedArgsJSON,
				RuleID:       decision.RuleID,
				Risk:         string(decision.Risk),
				Reason:       decision.Reason,
			}, decision.ApprovalTTL)
			reviewer = res.Reviewer
			f.recordAudit(audit.Event{
				AgentID:      agentID,
				ToolName:     "resource:read",
				ArgsRedacted: redactedArgsJSON,
				Decision:     string(res.Status),
				RuleID:       decision.RuleID,
				Risk:         string(decision.Risk),
				Reviewer:     res.Reviewer,
				Reason:       res.DecisionNote,
			})
			if res.Status != hitl.StatusApproved {
				return errorResponse(msg.ID, CodeHITLDenied, fmt.Sprintf("Blocked by toolgate HITL (%s)", res.Status), nil)
			}
		}
	}

	resp, err := f.upstream.Call(ctx, msg)
	if err != nil {
		return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream resources/read failed: %v", err), nil)
	}
	if resp.Error != nil {
		return resp
	}

	resp, finalDecision, finalNote := f.inspectContentBlocks(resp, cfg, "contents")
	f.recordAudit(audit.Event{
		AgentID:      agentID,
		ToolName:     "resource:read",
		ArgsRedacted: redactedArgsJSON,
		Decision:     finalDecision,
		RuleID:       decision.RuleID,
		Risk:         string(decision.Risk),
		Reviewer:     reviewer,
		Reason:       finalNote,
	})
	return resp
}

func (f *Firewall) checkToolPin(toolName string) string {
	f.toolMu.RLock()
	if reason, bad := f.blockedTools[toolName]; bad {
		f.toolMu.RUnlock()
		return reason
	}
	f.toolMu.RUnlock()

	if f.lockfile != nil {
		if _, ok := f.lockfile.Tools[toolName]; !ok {
			return fmt.Sprintf("tool %q is not pinned in lockfile", toolName)
		}
	}
	return ""
}

func (f *Firewall) inspectResponse(resp Message, cfg policy.Config) (Message, string, string) {
	return f.inspectContentBlocks(resp, cfg, "content")
}

func (f *Firewall) inspectContentBlocks(resp Message, cfg policy.Config, fieldName string) (Message, string, string) {
	var toolRes map[string]any
	if err := json.Unmarshal(resp.Result, &toolRes); err != nil {
		return resp, "ALLOW", "Executed safely."
	}
	contentSlice, ok := toolRes[fieldName].([]any)
	if !ok {
		return resp, "ALLOW", "Executed safely."
	}

	decision := "ALLOW"
	notes := []string{}
	modified := false

	for i, item := range contentSlice {
		block, ok := item.(map[string]any)
		if !ok {
			continue
		}
		text, ok := block["text"].(string)
		if !ok {
			continue
		}

		// Response DLP
		if cfg.DLP.Enabled {
			redacted, matches := f.dlp.Redact(text)
			if len(matches) > 0 {
				notes = append(notes, fmt.Sprintf("redacted %d secret/PII item(s) from tool output", len(matches)))
				if cfg.DLP.OnResponseSecret == "block" {
					text = "[TOOLGATE DLP: Upstream tool response blocked because it contained sensitive secrets/PII.]"
					decision = "DLP_BLOCKED"
				} else if cfg.DLP.OnResponseSecret == "redact" {
					text = redacted
				}
				modified = true
			}
		}

		// Indirect Prompt Injection Inspection
		if cfg.InjectionGuard.Enabled {
			inspected, findings := inspector.Apply(text, cfg.InjectionGuard.OnResponseInjection)
			if len(findings) > 0 {
				notes = append(notes, fmt.Sprintf("detected %d indirect prompt-injection indicator(s)", len(findings)))
				if cfg.InjectionGuard.OnResponseInjection == "quarantine" {
					decision = "QUARANTINED"
				}
				text = inspected
				modified = true
			}
		}

		block["text"] = text
		contentSlice[i] = block
	}

	if modified {
		toolRes[fieldName] = contentSlice
		if b, err := json.Marshal(toolRes); err == nil {
			resp.Result = b
		}
	}

	note := "Tool call executed safely."
	if len(notes) > 0 {
		note = strings.Join(notes, "; ")
	}
	return resp, decision, note
}

func (f *Firewall) recordAudit(ev audit.Event) {
	if f.audit == nil {
		return
	}
	_, _ = f.audit.Record(ev)
}

// ServeStdio reads newline-delimited JSON-RPC messages from in and writes responses to out.
func (f *Firewall) ServeStdio(ctx context.Context, in io.Reader, out io.Writer, agentID string) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)

	var writeMu sync.Mutex
	var wg sync.WaitGroup

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var msg Message
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}
		wg.Add(1)
		go func(m Message) {
			defer wg.Done()
			resp, shouldReply := f.Handle(ctx, agentID, m)
			if !shouldReply {
				return
			}
			b, err := json.Marshal(resp)
			if err != nil {
				return
			}
			b = append(b, '\n')
			writeMu.Lock()
			_, _ = out.Write(b)
			writeMu.Unlock()
		}(msg)
	}
	wg.Wait()
	return scanner.Err()
}

// HTTPHandler exposes Streamable HTTP MCP JSON-RPC handling at POST /mcp.
func (f *Firewall) HTTPHandler(defaultAgentID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var msg Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(errorResponse(nil, -32700, "parse error", nil))
			return
		}
		agentID := r.Header.Get("X-Agent-ID")
		if agentID == "" {
			agentID = defaultAgentID
		}
		resp, shouldReply := f.Handle(r.Context(), agentID, msg)
		if !shouldReply {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// FetchTools queries initialize + tools/list on an Upstream to support `toolgate pin`.
func FetchTools(ctx context.Context, upstream Upstream) ([]pinning.ToolDefinition, error) {
	initMsg := Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"toolgate-pin","version":"0.1.0"}}`),
	}
	if _, err := upstream.Call(ctx, initMsg); err != nil {
		return nil, fmt.Errorf("upstream initialize failed: %w", err)
	}
	_ = upstream.Notify(ctx, Message{JSONRPC: "2.0", Method: "notifications/initialized"})

	listResp, err := upstream.Call(ctx, Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`2`),
		Method:  "tools/list",
		Params:  json.RawMessage(`{}`),
	})
	if err != nil {
		return nil, fmt.Errorf("upstream tools/list failed: %w", err)
	}
	if listResp.Error != nil {
		return nil, errors.New(listResp.Error.Message)
	}
	var parsed struct {
		Tools []pinning.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(listResp.Result, &parsed); err != nil {
		return nil, fmt.Errorf("parse tools/list result: %w", err)
	}
	return parsed.Tools, nil
}

func errorResponse(id json.RawMessage, code int, message string, data any) Message {
	return Message{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
}
