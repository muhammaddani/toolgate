package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// defaultProbeTimeout bounds how long a server may ignore server/discover before it is treated
// as a legacy server. Some never answer requests they do not know.
const defaultProbeTimeout = 5 * time.Second

type era int

const (
	eraUnknown era = iota
	eraLegacy
	eraModern
)

// Adapter lets clients of any supported MCP revision use one upstream server, whichever revision
// that server speaks. It finds out once and does the initialize handshake when it is needed.
type Adapter struct {
	inner        Upstream
	probeTimeout time.Duration

	mu         sync.Mutex
	era        era
	handshake  object // initialize result of a legacy server
	discovered object // server/discover result of a modern server
}

// Adapt wraps an upstream server connection. A router already adapts each of its servers.
func Adapt(u Upstream) Upstream {
	switch u.(type) {
	case *Adapter, *MultiUpstream:
		return u
	}
	return &Adapter{inner: u, probeTimeout: defaultProbeTimeout}
}

// Close closes the wrapped connection.
func (a *Adapter) Close() error { return a.inner.Close() }

// Call translates a request to the revision of the server.
func (a *Adapter) Call(ctx context.Context, msg Message) (Message, error) {
	switch msg.Method {
	case "initialize":
		return a.initialize(ctx, msg)
	case "server/discover":
		return a.discover(ctx, msg)
	}
	resp, err := a.forward(ctx, msg)
	if errors.Is(err, errSessionExpired) {
		// The server refused the request without running it, so it is safe to send it again.
		a.reset()
		resp, err = a.forward(ctx, msg)
	}
	var status *httpStatusError
	if errors.As(err, &status) && status.notMCP() {
		a.reset() // the server may have been replaced; look again on the next request
	}
	return resp, err
}

func (a *Adapter) forward(ctx context.Context, msg Message) (Message, error) {
	current, err := a.ensure(ctx, nil)
	if err != nil {
		return Message{}, err
	}
	if current == eraLegacy {
		return a.inner.Call(ctx, withLegacyMeta(msg))
	}
	if msg.Method == "ping" || msg.Method == "logging/setLevel" {
		return Message{JSONRPC: "2.0", ID: msg.ID, Result: emptyObject}, nil // removed from the protocol
	}
	return a.inner.Call(ctx, withModernMeta(msg))
}

// Notify forwards notifications to legacy servers. The adapter completes the handshake itself,
// and the modern protocol has no client notification that applies here.
func (a *Adapter) Notify(ctx context.Context, msg Message) error {
	a.mu.Lock()
	legacy := a.era == eraLegacy
	a.mu.Unlock()
	if !legacy || msg.Method == "notifications/initialized" {
		return nil
	}
	return a.inner.Notify(ctx, withLegacyMeta(msg))
}

func (a *Adapter) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.era, a.handshake, a.discovered = eraUnknown, nil, nil
}

// ensure finds out which revision the server speaks. opening holds the parameters of a client's
// own initialize request: that client expects a legacy server, so the handshake is tried first.
func (a *Adapter) ensure(ctx context.Context, opening json.RawMessage) (era, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.era != eraUnknown {
		return a.era, nil
	}
	if opening == nil {
		modern, err := a.probe(ctx, a.probeTimeout)
		if err != nil {
			return eraUnknown, err
		}
		if modern {
			return a.era, nil
		}
	}
	err := a.shakeHands(ctx, opening)
	if err == nil {
		return a.era, nil
	}
	// A modern server refuses initialize. It may also have been too slow to answer the first probe.
	if modern, probeErr := a.probe(ctx, a.probeTimeout); probeErr == nil && modern {
		return a.era, nil
	}
	return eraUnknown, err
}

// probe asks for server/discover. False without an error means the server is legacy.
func (a *Adapter) probe(ctx context.Context, timeout time.Duration) (bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := a.inner.Call(probeCtx, withModernMeta(Message{
		JSONRPC: "2.0", ID: json.RawMessage(`"toolgate-discover"`), Method: "server/discover",
	}))
	if err != nil {
		var status *httpStatusError
		if errors.As(err, &status) && status.notMCP() {
			return false, nil
		}
		if ctx.Err() == nil && probeCtx.Err() != nil {
			return false, nil
		}
		return false, fmt.Errorf("server/discover: %w", err)
	}

	var supported []string
	if resp.Error != nil {
		switch resp.Error.Code {
		case codeUnsupportedVersion:
			var data struct {
				Supported []string `json:"supported"`
			}
			b, _ := json.Marshal(resp.Error.Data)
			_ = json.Unmarshal(b, &data)
			supported = data.Supported
		case codeHeaderMismatch, codeMissingClientCapability:
			return false, fmt.Errorf("server/discover was refused with code %d", resp.Error.Code)
		default:
			return false, nil
		}
	} else {
		result, _ := parseObject(resp.Result)
		_ = json.Unmarshal(result["supportedVersions"], &supported)
		if slices.Contains(supported, modernVersion) {
			a.era, a.discovered = eraModern, result
			return true, nil
		}
	}
	if len(supported) == 0 || slices.ContainsFunc(supported, func(v string) bool { return slices.Contains(legacyVersions, v) }) {
		return false, nil
	}
	return false, fmt.Errorf("the server supports only MCP versions toolgate does not know")
}

// shakeHands performs the legacy handshake. No client capabilities are declared: toolgate does
// not relay requests from the server to the client, so the server must not wait for answers.
func (a *Adapter) shakeHands(ctx context.Context, opening json.RawMessage) error {
	client, _ := parseObject(opening)
	params := object{
		"protocolVersion": quoted(negotiateLegacy(client.text("protocolVersion"))),
		"capabilities":    emptyObject,
		"clientInfo":      identity("toolgate"),
	}
	if info, ok := client["clientInfo"]; ok {
		params["clientInfo"] = info
	}
	resp, err := a.inner.Call(ctx, Message{
		JSONRPC: "2.0", ID: json.RawMessage(`"toolgate-initialize"`), Method: "initialize", Params: params.raw(),
	})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	if resp.Error != nil {
		return fmt.Errorf("initialize was refused with code %d", resp.Error.Code)
	}
	result, _ := parseObject(resp.Result)
	if version := result.text("protocolVersion"); version != "" && !slices.Contains(legacyVersions, version) {
		return fmt.Errorf("the server chose an MCP version toolgate does not know")
	}
	if err := a.inner.Notify(ctx, Message{JSONRPC: "2.0", Method: "notifications/initialized"}); err != nil {
		return fmt.Errorf("notifications/initialized: %w", err)
	}
	a.era, a.handshake = eraLegacy, result
	return nil
}

// initialize answers a legacy client.
func (a *Adapter) initialize(ctx context.Context, msg Message) (Message, error) {
	opening := msg.Params
	if isNull(opening) {
		opening = emptyObject
	}
	current, err := a.ensure(ctx, opening)
	if err != nil {
		return Message{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	client, _ := parseObject(opening)
	version := negotiateLegacy(client.text("protocolVersion"))
	if current == eraLegacy {
		// Several clients can share one handshake, so the server may have settled on a newer
		// revision than this client knows. Revision names are dates and compare as text.
		result := maps.Clone(a.handshake)
		if result == nil {
			result = object{}
		}
		if settled := result.text("protocolVersion"); settled == "" || version < settled {
			result["protocolVersion"] = quoted(version)
		}
		return Message{JSONRPC: "2.0", ID: msg.ID, Result: result.raw()}, nil
	}
	meta, _ := parseObject(a.discovered["_meta"])
	info, ok := meta[metaServerInfo]
	if !ok {
		info = json.RawMessage(`{"name":"unknown","version":"unknown"}`)
	}
	result := object{
		"protocolVersion": quoted(version),
		"capabilities":    advertisedCapabilities(a.discovered["capabilities"]),
		"serverInfo":      info,
	}
	if text, ok := a.discovered["instructions"]; ok {
		result["instructions"] = text
	}
	return Message{JSONRPC: "2.0", ID: msg.ID, Result: result.raw()}, nil
}

// discover answers a modern client.
func (a *Adapter) discover(ctx context.Context, msg Message) (Message, error) {
	current, err := a.ensure(ctx, nil)
	if err != nil {
		return Message{}, err
	}
	if current == eraModern {
		resp, err := a.inner.Call(ctx, withModernMeta(msg))
		if err != nil || resp.Error != nil {
			return resp, err
		}
		result, ok := parseObject(resp.Result)
		if !ok {
			return Message{}, errors.New("server/discover returned no result object")
		}
		result["supportedVersions"], _ = json.Marshal([]string{modernVersion})
		result["capabilities"] = advertisedCapabilities(result["capabilities"])
		resp.Result = result.raw()
		return resp, nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	versions, _ := json.Marshal([]string{modernVersion})
	result := object{
		"supportedVersions": versions,
		"capabilities":      advertisedCapabilities(a.handshake["capabilities"]),
	}
	if info, ok := a.handshake["serverInfo"]; ok {
		result["_meta"] = object{metaServerInfo: info}.raw()
	}
	if text, ok := a.handshake["instructions"]; ok {
		result["instructions"] = text
	}
	return Message{JSONRPC: "2.0", ID: msg.ID, Result: result.raw()}, nil
}
