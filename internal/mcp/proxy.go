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
	"os"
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

// Security-specific JSON-RPC 2.0 error codes. They lie outside -32768 to -32000, the range that
// JSON-RPC and MCP reserve for themselves.
const (
	CodePinViolation = -31010
	CodeAuditFailed  = -31011
	CodePolicyDenied = -31020
	CodeDLPBlocked   = -31021
	CodeHITLDenied   = -31022
	CodeRateLimited  = -31029
	CodeInternal     = -32603

	codeMethodNotAllowed = -32601
)

// maxMessageBytes bounds a single JSON-RPC message on every transport.
const maxMessageBytes = 10 * 1024 * 1024

// pinRecheckInterval bounds how long a verified upstream tool manifest is trusted
// before tools/call re-fetches and re-verifies it.
const pinRecheckInterval = time.Minute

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

// Firewall enforces pinning, rate limits, DLP, Policy-as-Code, HITL, injection inspection, and audit logging.
type Firewall struct {
	upstream Upstream
	engine   *policy.Engine
	lockfile *pinning.Lockfile
	dlp      *dlp.Scanner
	patterns *dlp.Scanner // known secret formats only, without entropy checks
	limiter  *ratelimit.Limiter
	hitl     *hitl.Manager
	audit    *audit.Store

	toolMu       sync.RWMutex
	blockedTools map[string]string // toolName -> violation reason

	verifyMu     sync.Mutex
	lastVerified time.Time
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
		patterns:     dlp.NewScanner(false, 0),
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
		// Only genuine notifications may skip the pipeline. Forwarding an ID-less
		// "tools/call" would execute it upstream without any policy decision.
		if strings.HasPrefix(msg.Method, "notifications/") {
			_ = f.upstream.Notify(ctx, msg)
		} else {
			f.recordMethodDenied(agentID, msg.Method, "request sent without an id")
		}
		return Message{}, false
	}
	if msg.Method == "" {
		return Message{}, false // a stray response, not a request
	}

	msg, req, rpcErr := f.prepare(agentID, msg)
	if rpcErr != nil {
		return Message{JSONRPC: "2.0", ID: msg.ID, Error: rpcErr}, true
	}
	return finish(msg.Method, req.modern, f.dispatch(ctx, agentID, msg, req)), true
}

func (f *Firewall) dispatch(ctx context.Context, agentID string, msg Message, req request) Message {
	switch msg.Method {
	case "tools/list":
		return f.handleToolsList(ctx, agentID, msg)
	case "tools/call":
		return f.handleToolsCall(ctx, agentID, msg, req)
	case "resources/read":
		return f.handleResourceRead(ctx, agentID, msg, req)
	case "prompts/get", "completion/complete":
		return f.handleInspectedPassthrough(ctx, agentID, msg, req)
	case "initialize":
		if !req.modern {
			return f.handleOpening(ctx, msg)
		}
	case "server/discover":
		if !req.modern {
			return errorResponse(msg.ID, codeInvalidParams, "Invalid params: _meta must contain "+metaVersion, nil)
		}
		return f.handleOpening(ctx, msg)
	case "ping", "logging/setLevel":
		if !req.modern { // removed from the modern protocol
			return f.passthrough(ctx, msg)
		}
	case "resources/list", "resources/templates/list", "prompts/list":
		return f.passthrough(ctx, msg)
	}
	// Fail closed: a method the pipeline does not understand cannot be policed.
	f.recordMethodDenied(agentID, msg.Method, "method is not supported by toolgate")
	// A subscription never ends with a response, so forwarding it would only block.
	if f.engine.Config().Mode == "enforce" || msg.Method == "subscriptions/listen" {
		return errorResponse(msg.ID, codeMethodNotAllowed, fmt.Sprintf("Blocked by toolgate: method %q is not supported", msg.Method), nil)
	}
	return f.passthrough(ctx, msg)
}

// handleOpening forwards the first request of a client. The server's instructions are written
// for the model, so they are inspected like tool output.
func (f *Firewall) handleOpening(ctx context.Context, msg Message) Message {
	resp := f.passthrough(ctx, msg)
	result, ok := parseObject(resp.Result)
	if resp.Error != nil || !ok {
		return resp
	}
	if text := result.text("instructions"); text != "" {
		ti := &textInspector{fw: f, cfg: f.engine.Config()}
		if inspected := ti.text(text); ti.modified {
			result["instructions"] = quoted(inspected)
			resp.Result = result.raw()
		}
	}
	return resp
}

func (f *Firewall) recordMethodDenied(agentID, method, reason string) {
	_ = f.recordAudit(audit.Event{
		AgentID:  agentID,
		ToolName: "method:" + method,
		Decision: "DENY",
		RuleID:   "method_allowlist",
		Risk:     string(policy.RiskHigh),
		Reason:   reason,
	})
}

func (f *Firewall) passthrough(ctx context.Context, msg Message) Message {
	resp, err := f.upstream.Call(ctx, msg)
	if err != nil {
		return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream error: %v", err), nil)
	}
	return resp
}

// handleInspectedPassthrough forwards methods that carry free-form text in both directions,
// applying request DLP and response DLP + injection inspection.
func (f *Firewall) handleInspectedPassthrough(ctx context.Context, agentID string, msg Message, req request) Message {
	cfg := f.engine.Config()
	trail := auditTrail{fw: f}
	if cfg.DLP.Enabled && len(msg.Params) > 0 {
		params, err := decodeJSON(msg.Params)
		if err != nil {
			return errorResponse(msg.ID, -32602, "invalid params", nil)
		}
		// Forward what is scanned. With duplicate keys, the server could read a different value.
		msg.Params, _ = json.Marshal(params)
		if obj, ok := params.(map[string]any); ok && req.modern {
			delete(obj, "_meta") // checked in prepare
			delete(obj, "requestState")
		}
		redacted, matches := f.dlp.ScanAndRedactValue(params)
		if _, _, stateClean := f.scanRetry(request{requestState: req.requestState}); !stateClean {
			matches = append(matches, dlp.Match{Type: "request_state"})
		}
		if len(matches) > 0 && cfg.DLP.OnRequestSecret != "alert" {
			b, _ := json.Marshal(redacted)
			trail.record(audit.Event{
				AgentID:      agentID,
				ToolName:     "method:" + msg.Method,
				ArgsRedacted: string(b),
				Decision:     "DLP_BLOCKED",
				RuleID:       "dlp/request",
				Risk:         string(policy.RiskCritical),
				Reason:       "sensitive secret/PII detected in request params",
			})
			if cfg.Mode == "enforce" {
				return errorResponse(msg.ID, CodeDLPBlocked, "Blocked by toolgate DLP: sensitive secret/PII detected in params", nil)
			}
		}
	}
	resp := f.passthrough(ctx, msg)
	if resp.Error != nil {
		return f.inspectError(resp, cfg)
	}
	resp, decision, note := f.inspectResponse(resp, cfg)
	trail.record(audit.Event{
		AgentID:  agentID,
		ToolName: "method:" + msg.Method,
		Decision: decision,
		RuleID:   "inspected_passthrough",
		Risk:     string(policy.RiskLow),
		Reason:   note,
	})
	if trail.mustBlock(cfg) {
		return auditFailedResponse(msg.ID, true)
	}
	return resp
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

	// rawList keeps fields toolgate does not model (annotations, nextCursor, ...).
	var rawList map[string]json.RawMessage
	var rawTools []json.RawMessage
	var tools []pinning.ToolDefinition
	err = json.Unmarshal(resp.Result, &rawList)
	if err == nil {
		err = json.Unmarshal(rawList["tools"], &rawTools)
	}
	if err == nil {
		err = json.Unmarshal(rawList["tools"], &tools)
	}
	if err != nil {
		return errorResponse(msg.ID, CodePinViolation, "Blocked by toolgate pinning: upstream tools/list could not be parsed", nil)
	}

	blockedMap := f.verifyTools(agentID, tools, cfg)

	if len(blockedMap) > 0 && cfg.Mode == "enforce" && cfg.Pinning.OnMismatch == "block" {
		safeTools := make([]json.RawMessage, 0, len(rawTools))
		for i, t := range tools {
			if _, bad := blockedMap[t.Name]; !bad {
				safeTools = append(safeTools, rawTools[i])
			}
		}
		if rawList["tools"], err = json.Marshal(safeTools); err == nil {
			resp.Result, err = json.Marshal(rawList)
		}
		if err != nil {
			return errorResponse(msg.ID, CodeInternal, "failed to filter upstream tools/list", nil)
		}
	}
	return resp
}

// verifyTools checks live definitions against the lockfile, audits violations, and
// updates the blocked set for exactly the tools seen (tools/list may be paginated).
func (f *Firewall) verifyTools(agentID string, tools []pinning.ToolDefinition, cfg policy.Config) map[string]string {
	var lf *pinning.Lockfile
	if cfg.Pinning.Enabled {
		lf = f.lockfile
	}
	issues := pinning.Verify(lf, tools, cfg.Pinning.BlockPoisonedDescriptions)

	blockedMap := make(map[string]string)
	for _, issue := range issues {
		blockedMap[issue.ToolName] = issue.Detail
		_ = f.recordAudit(audit.Event{
			AgentID:  agentID,
			ToolName: issue.ToolName,
			Decision: "PIN_VIOLATION",
			RuleID:   "pinning/" + issue.Kind,
			Risk:     string(policy.RiskCritical),
			Reason:   issue.Detail,
		})
	}

	f.toolMu.Lock()
	for _, t := range tools {
		if reason, bad := blockedMap[t.Name]; bad {
			f.blockedTools[t.Name] = reason
		} else {
			delete(f.blockedTools, t.Name)
		}
	}
	f.toolMu.Unlock()
	return blockedMap
}

// ensureVerified re-verifies the live upstream manifest when it was never checked or the
// last check is stale, so a client cannot dodge rug-pull detection by skipping tools/list.
func (f *Firewall) ensureVerified(ctx context.Context, agentID string, cfg policy.Config) error {
	if f.lockfile == nil && !cfg.Pinning.BlockPoisonedDescriptions {
		return nil
	}
	f.verifyMu.Lock()
	defer f.verifyMu.Unlock()
	if !f.lastVerified.IsZero() && time.Since(f.lastVerified) < pinRecheckInterval {
		return nil
	}
	tools, err := listTools(ctx, f.upstream, object{})
	if err != nil {
		return err
	}
	f.verifyTools(agentID, tools, cfg)
	f.lastVerified = time.Now()
	return nil
}

func (f *Firewall) handleToolsCall(ctx context.Context, agentID string, msg Message, req request) Message {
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
	trail := auditTrail{fw: f}

	// Redact arguments early for safe audit logging
	redactedVal, dlpMatches := f.dlp.ScanAndRedactValue(params.Arguments)
	redactedArgs, _ := redactedVal.(map[string]any)
	redactedInput, inputMatches, stateClean := f.scanRetry(req)
	dlpMatches = append(dlpMatches, inputMatches...)
	redactedArgsJSON := auditedArgs(redactedArgs, redactedInput)

	// Stage 1: Tool Pinning & Poisoning Check
	if cfg.Pinning.Enabled {
		reason := ""
		if err := f.ensureVerified(ctx, agentID, cfg); err != nil {
			reason = fmt.Sprintf("could not verify upstream tool definitions: %v", err)
		} else {
			reason = f.checkToolPin(params.Name)
		}
		if reason != "" {
			trail.record(audit.Event{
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
		trail.record(audit.Event{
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
		if cfg.DLP.OnRequestSecret == "block" || (cfg.DLP.OnRequestSecret == "redact" && !stateClean) {
			trail.record(audit.Event{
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
			req.inputResponses = redactedInput
		}
	}

	// Stage 4: Policy-as-Code Evaluation
	decision := f.engine.Evaluate(params.Name, forwardArgs)
	reviewer := ""
	switch decision.Action {
	case policy.ActionDeny:
		trail.record(audit.Event{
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
		trail.record(audit.Event{
			AgentID:      agentID,
			ToolName:     params.Name,
			ArgsRedacted: redactedArgsJSON,
			Decision:     "REQUIRE_APPROVAL",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reason:       decision.Reason,
		})
		if enforce {
			if trail.mustBlock(cfg) {
				return auditFailedResponse(msg.ID, false)
			}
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
			trail.record(audit.Event{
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
	forwardMsg := msg
	forwardMsg.Params = req.forwardParams(map[string]any{
		"name":      params.Name,
		"arguments": forwardArgs,
	})

	// Stage 5: Execute upstream MCP tool
	// Recorded before the upstream runs, so nothing executes without an audit entry.
	trail.record(audit.Event{
		AgentID:      agentID,
		ToolName:     params.Name,
		ArgsRedacted: redactedArgsJSON,
		Decision:     "FORWARDED",
		RuleID:       decision.RuleID,
		Risk:         string(decision.Risk),
		Reviewer:     reviewer,
		Reason:       "Sent to upstream; the outcome is recorded separately.",
	})
	if trail.mustBlock(cfg) {
		return auditFailedResponse(msg.ID, false)
	}
	resp, err := f.upstream.Call(ctx, forwardMsg)
	if err != nil {
		trail.record(audit.Event{
			AgentID:      agentID,
			ToolName:     params.Name,
			ArgsRedacted: redactedArgsJSON,
			Decision:     "UPSTREAM_ERROR",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reviewer:     reviewer,
			Reason:       "No response from upstream; the request may have been executed.",
		})
		if trail.mustBlock(cfg) {
			return auditFailedResponse(msg.ID, true)
		}
		return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream tools/call failed: %v", err), nil)
	}
	if resp.Error != nil {
		trail.record(audit.Event{
			AgentID:      agentID,
			ToolName:     params.Name,
			ArgsRedacted: redactedArgsJSON,
			Decision:     "UPSTREAM_ERROR",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reviewer:     reviewer,
			Reason:       "Call was forwarded; upstream returned an error.",
		})
		if trail.mustBlock(cfg) {
			return auditFailedResponse(msg.ID, true)
		}
		return f.inspectError(resp, cfg)
	}

	// Stage 6: Response DLP & Indirect Prompt Injection Inspection
	resp, finalDecision, finalNote := f.inspectResponse(resp, cfg)
	trail.record(audit.Event{
		AgentID:      agentID,
		ToolName:     params.Name,
		ArgsRedacted: redactedArgsJSON,
		Decision:     finalDecision,
		RuleID:       decision.RuleID,
		Risk:         string(decision.Risk),
		Reviewer:     reviewer,
		Reason:       finalNote,
	})
	if trail.mustBlock(cfg) {
		return auditFailedResponse(msg.ID, true)
	}
	return resp
}

func (f *Firewall) handleResourceRead(ctx context.Context, agentID string, msg Message, req request) Message {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.URI == "" {
		return errorResponse(msg.ID, -32602, "invalid resources/read params", nil)
	}

	cfg := f.engine.Config()
	enforce := cfg.Mode == "enforce"
	trail := auditTrail{fw: f}
	args := map[string]any{"uri": params.URI}
	redactedVal, _ := f.dlp.ScanAndRedactValue(args)
	redactedInput, inputMatches, stateClean := f.scanRetry(req)
	redactedArgsJSON := auditedArgs(redactedVal, redactedInput)

	if allowed, _ := f.limiter.Allow(agentID, "resource:read"); !allowed {
		reason := "rate limit exceeded for resources/read"
		trail.record(audit.Event{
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

	if cfg.DLP.Enabled && len(inputMatches) > 0 && cfg.DLP.OnRequestSecret != "alert" {
		if cfg.DLP.OnRequestSecret == "redact" && stateClean {
			req.inputResponses = redactedInput
		} else {
			reason := "sensitive secret/PII detected in the input sent with resources/read"
			trail.record(audit.Event{
				AgentID:      agentID,
				ToolName:     "resource:read",
				ArgsRedacted: redactedArgsJSON,
				Decision:     "DLP_BLOCKED",
				RuleID:       "dlp/request",
				Risk:         string(policy.RiskCritical),
				Reason:       reason,
			})
			if enforce {
				return errorResponse(msg.ID, CodeDLPBlocked, "Blocked by toolgate DLP: "+reason, nil)
			}
		}
	}

	decision := f.engine.Evaluate("resource:read", args)
	reviewer := ""
	switch decision.Action {
	case policy.ActionDeny:
		trail.record(audit.Event{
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
		trail.record(audit.Event{
			AgentID:      agentID,
			ToolName:     "resource:read",
			ArgsRedacted: redactedArgsJSON,
			Decision:     "REQUIRE_APPROVAL",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reason:       decision.Reason,
		})
		if enforce {
			if trail.mustBlock(cfg) {
				return auditFailedResponse(msg.ID, false)
			}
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
			trail.record(audit.Event{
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

	// Forward only the URI that was evaluated: the raw params could carry duplicate or
	// case-variant keys that the upstream parses differently from toolgate.
	forwardMsg := msg
	forwardMsg.Params = req.forwardParams(map[string]any{"uri": params.URI})
	// Recorded before the upstream runs, so nothing executes without an audit entry.
	trail.record(audit.Event{
		AgentID:      agentID,
		ToolName:     "resource:read",
		ArgsRedacted: redactedArgsJSON,
		Decision:     "FORWARDED",
		RuleID:       decision.RuleID,
		Risk:         string(decision.Risk),
		Reviewer:     reviewer,
		Reason:       "Sent to upstream; the outcome is recorded separately.",
	})
	if trail.mustBlock(cfg) {
		return auditFailedResponse(msg.ID, false)
	}
	resp, err := f.upstream.Call(ctx, forwardMsg)
	if err != nil {
		trail.record(audit.Event{
			AgentID:      agentID,
			ToolName:     "resource:read",
			ArgsRedacted: redactedArgsJSON,
			Decision:     "UPSTREAM_ERROR",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reviewer:     reviewer,
			Reason:       "No response from upstream; the request may have been executed.",
		})
		if trail.mustBlock(cfg) {
			return auditFailedResponse(msg.ID, true)
		}
		return errorResponse(msg.ID, CodeInternal, fmt.Sprintf("upstream resources/read failed: %v", err), nil)
	}
	if resp.Error != nil {
		trail.record(audit.Event{
			AgentID:      agentID,
			ToolName:     "resource:read",
			ArgsRedacted: redactedArgsJSON,
			Decision:     "UPSTREAM_ERROR",
			RuleID:       decision.RuleID,
			Risk:         string(decision.Risk),
			Reviewer:     reviewer,
			Reason:       "Read was forwarded; upstream returned an error.",
		})
		if trail.mustBlock(cfg) {
			return auditFailedResponse(msg.ID, true)
		}
		return f.inspectError(resp, cfg)
	}

	resp, finalDecision, finalNote := f.inspectResponse(resp, cfg)
	trail.record(audit.Event{
		AgentID:      agentID,
		ToolName:     "resource:read",
		ArgsRedacted: redactedArgsJSON,
		Decision:     finalDecision,
		RuleID:       decision.RuleID,
		Risk:         string(decision.Risk),
		Reviewer:     reviewer,
		Reason:       finalNote,
	})
	if trail.mustBlock(cfg) {
		return auditFailedResponse(msg.ID, true)
	}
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

// textInspector applies response DLP and injection inspection, accumulating the outcome.
type textInspector struct {
	fw       *Firewall
	cfg      policy.Config
	decision string
	notes    []string
	modified bool
}

func (ti *textInspector) text(text string) string {
	if ti.cfg.DLP.Enabled {
		redacted, matches := ti.fw.dlp.Redact(text)
		if len(matches) > 0 {
			ti.notes = append(ti.notes, fmt.Sprintf("redacted %d secret/PII item(s) from tool output", len(matches)))
			switch ti.cfg.DLP.OnResponseSecret {
			case "block":
				text = "[TOOLGATE DLP: Upstream tool response blocked because it contained sensitive secrets/PII.]"
				ti.decision = "DLP_BLOCKED"
			case "redact":
				text = redacted
			}
			ti.modified = true
		}
	}
	if ti.cfg.InjectionGuard.Enabled {
		inspected, findings := inspector.Apply(text, ti.cfg.InjectionGuard.OnResponseInjection)
		if len(findings) > 0 {
			ti.notes = append(ti.notes, fmt.Sprintf("detected %d indirect prompt-injection indicator(s)", len(findings)))
			if ti.cfg.InjectionGuard.OnResponseInjection == "quarantine" {
				ti.decision = "QUARANTINED"
			}
			text = inspected
			ti.modified = true
		}
	}
	return text
}

// walk inspects every string nested in v.
func (ti *textInspector) walk(v any) any {
	switch val := v.(type) {
	case string:
		return ti.text(val)
	case []any:
		for i := range val {
			val[i] = ti.walk(val[i])
		}
	case map[string]any:
		for k := range val {
			val[k] = ti.walk(val[k])
		}
	}
	return v
}

// blocks inspects MCP content blocks (one block or a list), including embedded resources.
// Binary payloads (image/audio data, resource blobs) are left untouched.
func (ti *textInspector) blocks(v any) {
	switch val := v.(type) {
	case []any:
		for _, item := range val {
			ti.blocks(item)
		}
	case map[string]any:
		if text, ok := val["text"].(string); ok {
			val["text"] = ti.text(text)
		}
		if res, ok := val["resource"]; ok {
			ti.blocks(res)
		}
	}
}

// inspectResponse covers tools/call, resources/read, and prompts/get result shapes.
func (f *Firewall) inspectResponse(resp Message, cfg policy.Config) (Message, string, string) {
	ti := &textInspector{fw: f, cfg: cfg, decision: "ALLOW"}
	result, err := decodeJSON(resp.Result)
	if err != nil {
		return resp, "ALLOW", "Executed safely."
	}
	if obj, ok := result.(map[string]any); ok {
		if kind, present := obj["resultType"]; present {
			if name, _ := kind.(string); !knownResultType(name) {
				note := "The upstream returned a result type toolgate cannot inspect."
				return errorResponse(resp.ID, CodeInternal, "Blocked by toolgate: "+note, nil), "UPSTREAM_ERROR", note
			}
		}
		// Questions for the user or the model. requestState is opaque and must stay unchanged.
		if questions, ok := obj["inputRequests"].(map[string]any); ok {
			for _, q := range questions {
				if question, ok := q.(map[string]any); ok {
					question["params"] = ti.walk(question["params"])
				}
			}
		}
		ti.blocks(obj["content"])
		ti.blocks(obj["contents"])
		if sc, ok := obj["structuredContent"]; ok {
			obj["structuredContent"] = ti.walk(sc)
		}
		if msgs, ok := obj["messages"].([]any); ok {
			for _, m := range msgs {
				if mm, ok := m.(map[string]any); ok {
					ti.blocks(mm["content"])
				}
			}
		}
	} else {
		result = ti.walk(result)
	}

	if ti.modified {
		if b, err := json.Marshal(result); err == nil {
			resp.Result = b
		}
	}
	note := "Tool call executed safely."
	if len(ti.notes) > 0 {
		note = strings.Join(ti.notes, "; ")
	}
	return resp, ti.decision, note
}

// inspectError sanitizes upstream error text, which also reaches the model context.
func (f *Firewall) inspectError(resp Message, cfg policy.Config) Message {
	ti := &textInspector{fw: f, cfg: cfg}
	clean := *resp.Error
	clean.Message = ti.text(clean.Message)
	clean.Data = ti.walk(clean.Data)
	resp.Error = &clean
	return resp
}

// decodeJSON decodes into generic values without losing integer precision.
func decodeJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

// auditedArgs renders what the audit log and reviewers see. Answers to an earlier
// "input_required" result are shown next to the arguments.
func auditedArgs(redactedArgs, redactedInput any) string {
	shown := redactedArgs
	if redactedInput != nil {
		shown = map[string]any{"arguments": redactedArgs, "inputResponses": redactedInput}
	}
	b, _ := json.Marshal(shown)
	return string(b)
}

func (f *Firewall) recordAudit(ev audit.Event) error {
	if f.audit == nil {
		return nil
	}
	if _, err := f.audit.Record(ev); err != nil {
		fmt.Fprintf(os.Stderr, "toolgate: could not write %s for %q to the audit log: %v\n", ev.Decision, ev.ToolName, err)
		return err
	}
	return nil
}

// auditTrail records the events of one request and remembers whether any of them was lost.
type auditTrail struct {
	fw     *Firewall
	failed bool
}

func (t *auditTrail) record(ev audit.Event) {
	if err := t.fw.recordAudit(ev); err != nil {
		t.failed = true
	}
}

// mustBlock reports whether a lost event has to stop the request. Audit-only mode never blocks.
func (t *auditTrail) mustBlock(cfg policy.Config) bool {
	return t.failed && cfg.Mode == "enforce" && cfg.FailClosed
}

// auditFailedResponse tells the client whether the request already reached the upstream, so that
// it does not blindly repeat a call with side effects.
func auditFailedResponse(id json.RawMessage, forwarded bool) Message {
	text := "Blocked by toolgate: the audit log could not be written, so the request was not sent to the upstream server"
	if forwarded {
		text = "Response withheld by toolgate: the request was sent to the upstream server, but its outcome could not be written to the audit log. Check the result before retrying"
	}
	return errorResponse(id, CodeAuditFailed, text, map[string]any{"forwarded": forwarded})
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
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessageBytes)).Decode(&msg); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(errorResponse(nil, -32700, "parse error", nil))
			return
		}
		reply := func(status int, resp Message) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(resp)
		}
		if len(msg.ID) > 0 {
			if rpcErr := checkHTTPHeaders(r.Header, msg); rpcErr != nil {
				reply(http.StatusBadRequest, Message{JSONRPC: "2.0", ID: msg.ID, Error: rpcErr})
				return
			}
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
		status := http.StatusOK
		if _, modern := requestVersion(msg.Params); modern {
			status = httpStatus(resp.Error)
		}
		reply(status, resp)
	})
}

// FetchTools retrieves the tool manifest of an upstream server to support `toolgate pin`.
func FetchTools(ctx context.Context, upstream Upstream) ([]pinning.ToolDefinition, error) {
	return listTools(ctx, Adapt(upstream), object{})
}

// listTools retrieves the complete tool manifest, following pagination cursors.
func listTools(ctx context.Context, upstream Upstream, params object) ([]pinning.ToolDefinition, error) {
	const maxPages = 100
	var tools []pinning.ToolDefinition
	for page := 0; page < maxPages; page++ {
		resp, err := upstream.Call(ctx, Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`2`),
			Method:  "tools/list",
			Params:  params.raw(),
		})
		if err != nil {
			return nil, fmt.Errorf("upstream tools/list failed: %w", err)
		}
		if resp.Error != nil {
			return nil, errors.New(resp.Error.Message)
		}
		var parsed struct {
			Tools      []pinning.ToolDefinition `json:"tools"`
			NextCursor string                   `json:"nextCursor"`
		}
		if err := json.Unmarshal(resp.Result, &parsed); err != nil {
			return nil, fmt.Errorf("parse tools/list result: %w", err)
		}
		tools = append(tools, parsed.Tools...)
		if parsed.NextCursor == "" {
			return tools, nil
		}
		params["cursor"] = quoted(parsed.NextCursor)
	}
	return nil, fmt.Errorf("upstream tools/list exceeded %d pages", maxPages)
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
