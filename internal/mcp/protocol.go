package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/dlp"
	"github.com/muhammaddani/toolgate/internal/policy"
)

// Version is the toolgate release, also sent as its identity to MCP peers.
const Version = "0.6.0"

// modernVersion is the MCP revision that carries version, identity, and capabilities in the
// "_meta" of every request. Earlier ("legacy") revisions open with an initialize handshake.
const modernVersion = "2026-07-28"

// legacyVersions lists the supported handshake-based revisions, newest first.
var legacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// Error codes defined by JSON-RPC and by the MCP specification.
const (
	codeInvalidParams           = -32602
	codeHeaderMismatch          = -32020
	codeMissingClientCapability = -32021
	codeUnsupportedVersion      = -32022
	codeLegacyResourceNotFound  = -32002
)

const (
	metaPrefix       = "io.modelcontextprotocol/"
	metaVersion      = metaPrefix + "protocolVersion"
	metaClientInfo   = metaPrefix + "clientInfo"
	metaCapabilities = metaPrefix + "clientCapabilities"
	metaServerInfo   = metaPrefix + "serverInfo"

	resultComplete      = "complete"
	resultInputRequired = "input_required"
)

var emptyObject = json.RawMessage(`{}`)

// object is a JSON object whose values are kept exactly as they were received.
type object map[string]json.RawMessage

func parseObject(raw json.RawMessage) (object, bool) {
	var o object
	if err := json.Unmarshal(raw, &o); err != nil || o == nil {
		return nil, false
	}
	return o, true
}

func (o object) raw() json.RawMessage {
	b, _ := json.Marshal(o)
	return b
}

func (o object) text(key string) string {
	var s string
	_ = json.Unmarshal(o[key], &s)
	return s
}

func quoted(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

// requestVersion returns the protocol version declared in the request body, if any.
func requestVersion(params json.RawMessage) (string, bool) {
	p, _ := parseObject(params)
	meta, _ := parseObject(p["_meta"])
	raw, ok := meta[metaVersion]
	if !ok {
		return "", false
	}
	var version string
	_ = json.Unmarshal(raw, &version)
	return version, true
}

// checkRequestMeta validates the per-request protocol fields of a modern request.
func checkRequestMeta(params json.RawMessage) *RPCError {
	version, _ := requestVersion(params)
	if version != modernVersion {
		return unsupportedVersion(version)
	}
	p, _ := parseObject(params)
	meta, _ := parseObject(p["_meta"])
	if _, ok := parseObject(meta[metaCapabilities]); !ok {
		return &RPCError{Code: codeInvalidParams, Message: "Invalid params: _meta must contain " + metaCapabilities}
	}
	return nil
}

func unsupportedVersion(requested string) *RPCError {
	return &RPCError{
		Code:    codeUnsupportedVersion,
		Message: "Unsupported protocol version",
		Data:    map[string]any{"supported": []string{modernVersion}, "requested": requested},
	}
}

// request holds what toolgate keeps from the protocol-level part of an incoming request.
type request struct {
	modern bool
	meta   json.RawMessage // filtered "_meta", nil when there is nothing to forward

	// Set when a modern client retries a call with the input the server asked for.
	inputResponses any
	requestState   string
}

// prepare validates and filters "_meta". Only fields toolgate understands are forwarded:
// "_meta" reaches the upstream server, so anything else would be an unchecked way out for data.
func (f *Firewall) prepare(agentID string, msg Message) (Message, request, *RPCError) {
	params, ok := parseObject(msg.Params)
	if !ok {
		return msg, request{}, nil
	}
	_, modern := requestVersion(msg.Params)
	if modern {
		if rpcErr := checkRequestMeta(msg.Params); rpcErr != nil {
			return msg, request{}, rpcErr
		}
	}
	req := request{modern: modern}
	if raw, present := params["_meta"]; present {
		incoming, _ := parseObject(raw)
		meta := object{}
		var dropped []string
		keep := func(key string, value json.RawMessage) {
			if value == nil {
				return
			}
			if f.leaksSecret(value) {
				dropped = append(dropped, key)
				return
			}
			meta[key] = value
		}
		if modern {
			keep(metaVersion, quoted(modernVersion))
			if info, ok := parseObject(incoming[metaClientInfo]); ok {
				keep(metaClientInfo, object{"name": quoted(info.text("name")), "version": quoted(info.text("version"))}.raw())
			}
			keep(metaCapabilities, forwardedCapabilities(incoming[metaCapabilities]))
			if meta[metaCapabilities] == nil {
				meta[metaCapabilities] = emptyObject
			}
		}
		for _, key := range []string{"traceparent", "tracestate", "baggage"} {
			if s := incoming.text(key); s != "" {
				keep(key, quoted(s))
			}
		}
		if len(dropped) > 0 {
			_ = f.recordAudit(audit.Event{
				AgentID:  agentID,
				ToolName: "method:" + msg.Method,
				Decision: "DLP_BLOCKED",
				RuleID:   "dlp/request",
				Risk:     string(policy.RiskCritical),
				Reason:   "sensitive secret/PII removed from request metadata (" + strings.Join(dropped, ", ") + ")",
			})
		}
		delete(params, "_meta")
		if len(meta) > 0 {
			req.meta = meta.raw()
			params["_meta"] = req.meta
		}
		msg.Params = params.raw()
	}
	if modern {
		if raw, present := params["inputResponses"]; present {
			responses, err := decodeJSON(raw)
			if _, isObject := responses.(map[string]any); err != nil || !isObject {
				return msg, req, &RPCError{Code: codeInvalidParams, Message: "Invalid params: inputResponses must be an object"}
			}
			req.inputResponses = responses
		}
		if raw, present := params["requestState"]; present {
			if err := json.Unmarshal(raw, &req.requestState); err != nil {
				return msg, req, &RPCError{Code: codeInvalidParams, Message: "Invalid params: requestState must be a string"}
			}
		}
	}
	return msg, req, nil
}

// leaksSecret looks for known secret formats only. Entropy checks would flag trace IDs and
// opaque server state, which are random by design.
func (f *Firewall) leaksSecret(raw json.RawMessage) bool {
	if !f.engine.Config().DLP.Enabled {
		return false
	}
	value, err := decodeJSON(raw)
	if err != nil {
		return true
	}
	plain, _ := json.Marshal(value) // without the escapes that could hide a secret, keys included
	return len(f.patterns.Scan(string(plain))) > 0
}

// forwardedCapabilities keeps the client capabilities of the core protocol. Extensions are left
// out: they bring methods and result types that toolgate cannot inspect.
func forwardedCapabilities(raw json.RawMessage) json.RawMessage {
	caps, _ := parseObject(raw)
	out := object{}
	for _, key := range []string{"elicitation", "roots", "sampling"} {
		if v, ok := caps[key]; ok {
			out[key] = v
		}
	}
	return out.raw()
}

// isRetry reports whether the client is answering an earlier "input_required" result.
func (r request) isRetry() bool { return r.inputResponses != nil || r.requestState != "" }

// scanRetry checks the client's answers. The second result is false when a secret sits in the
// opaque server state, which cannot be redacted without breaking it.
func (f *Firewall) scanRetry(r request) (redacted any, matches []dlp.Match, stateClean bool) {
	stateClean = true
	if r.inputResponses != nil {
		redacted, matches = f.dlp.ScanAndRedactValue(r.inputResponses)
	}
	if r.requestState != "" {
		if found := f.patterns.Scan(r.requestState); len(found) > 0 {
			matches = append(matches, found...)
			stateClean = false
		}
	}
	return redacted, matches, stateClean
}

// forwardParams adds the protocol-level fields back to rebuilt request parameters.
func (r request) forwardParams(params map[string]any) json.RawMessage {
	if r.meta != nil {
		params["_meta"] = r.meta
	}
	if r.inputResponses != nil {
		params["inputResponses"] = r.inputResponses
	}
	if r.requestState != "" {
		params["requestState"] = r.requestState
	}
	b, _ := json.Marshal(params)
	return b
}

var cacheableMethods = []string{
	"server/discover", "tools/list", "prompts/list", "resources/list", "resources/templates/list", "resources/read",
}

// finish makes a response fit the revision the client speaks.
func finish(method string, modern bool, resp Message) Message {
	if resp.Error != nil {
		if modern && resp.Error.Code == codeLegacyResourceNotFound {
			clean := *resp.Error
			clean.Code = codeInvalidParams
			resp.Error = &clean
		}
		return resp
	}
	result, ok := parseObject(resp.Result)
	if !ok {
		return resp
	}
	kind := resultType(result)
	if !knownResultType(kind) {
		return errorResponse(resp.ID, CodeInternal, "Blocked by toolgate: the upstream server returned a result type toolgate cannot inspect", nil)
	}
	if !modern {
		if kind == resultInputRequired {
			return errorResponse(resp.ID, CodeInternal, "the upstream server needs additional input, which requires a client that supports MCP "+modernVersion, nil)
		}
		return resp
	}
	changed := false
	setDefault := func(key string, value json.RawMessage) {
		if _, present := result[key]; !present {
			result[key] = value
			changed = true
		}
	}
	setDefault("resultType", quoted(resultComplete))
	if kind == resultComplete && slices.Contains(cacheableMethods, method) {
		setDefault("ttlMs", json.RawMessage(`0`))
		setDefault("cacheScope", quoted("private"))
	}
	if changed {
		resp.Result = result.raw()
	}
	return resp
}

// resultType treats a missing type as complete, as the specification requires for older servers.
func resultType(result object) string {
	raw, ok := result["resultType"]
	if !ok {
		return resultComplete
	}
	var kind string
	_ = json.Unmarshal(raw, &kind)
	return kind
}

func knownResultType(kind string) bool {
	return kind == resultComplete || kind == resultInputRequired
}

// advertisedCapabilities removes server features that toolgate does not pass on.
func advertisedCapabilities(raw json.RawMessage) json.RawMessage {
	caps, _ := parseObject(raw)
	out := object{}
	for _, key := range []string{"completions", "prompts", "resources", "tools"} {
		if _, ok := caps[key]; ok {
			out[key] = emptyObject
		}
	}
	return out.raw()
}

// withModernMeta makes sure a request carries the fields every modern request needs. A request
// from a legacy client, or from toolgate itself, is sent under toolgate's own identity.
func withModernMeta(msg Message) Message {
	params, ok := parseObject(msg.Params)
	if !ok {
		params = object{}
	}
	meta, ok := parseObject(params["_meta"])
	if !ok {
		meta = object{}
	}
	if _, present := meta[metaVersion]; !present {
		meta[metaVersion] = quoted(modernVersion)
		meta[metaClientInfo] = identity("toolgate")
	}
	if _, present := meta[metaCapabilities]; !present {
		meta[metaCapabilities] = emptyObject
	}
	params["_meta"] = meta.raw()
	msg.Params = params.raw()
	return msg
}

// withLegacyMeta removes the fields that a handshake-based server does not know.
func withLegacyMeta(msg Message) Message {
	params, ok := parseObject(msg.Params)
	if !ok {
		return msg
	}
	meta, ok := parseObject(params["_meta"])
	if !ok {
		return msg
	}
	for key := range meta {
		if strings.HasPrefix(key, metaPrefix) {
			delete(meta, key)
		}
	}
	delete(params, "_meta")
	if len(meta) > 0 {
		params["_meta"] = meta.raw()
	}
	msg.Params = params.raw()
	return msg
}

func identity(name string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"name":%q,"version":%q}`, name, Version))
}

// negotiateLegacy picks the revision to use with a client that opened with initialize.
func negotiateLegacy(requested string) string {
	if slices.Contains(legacyVersions, requested) {
		return requested
	}
	return legacyVersions[0]
}

func resultMessage(id json.RawMessage, result any) Message {
	b, _ := json.Marshal(result)
	return Message{JSONRPC: "2.0", ID: id, Result: b}
}

func isNull(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}
