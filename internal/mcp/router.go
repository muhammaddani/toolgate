// Package mcp multi-server router aggregates multiple upstream MCP servers with namespacing.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
)

const namespaceSep = "__"

// MultiUpstream multiplexes multiple named MCP servers behind a single Upstream interface.
// Tool names are exposed as "<server>__<tool>" and resource URIs are routed by URI prefix or server lookup.
type MultiUpstream struct {
	servers map[string]Upstream
	order   []string
}

// NewMultiUpstream wraps a map of named Upstream instances.
func NewMultiUpstream(servers map[string]Upstream) *MultiUpstream {
	order := make([]string, 0, len(servers))
	adapted := make(map[string]Upstream, len(servers))
	for name, server := range servers {
		order = append(order, name)
		adapted[name] = Adapt(server) // each server may speak a different MCP revision
	}
	sort.Strings(order)
	return &MultiUpstream{
		servers: adapted,
		order:   order,
	}
}

// NewMultiUpstreamFromConfig launches all servers declared in toolgate.yaml.
func NewMultiUpstreamFromConfig(ctx context.Context, cfgs map[string]policy.ServerConfig) (*MultiUpstream, error) {
	servers := make(map[string]Upstream, len(cfgs))
	cleanupAll := func() {
		for _, u := range servers {
			_ = u.Close()
		}
	}

	for name, sc := range cfgs {
		var u Upstream
		var err error
		if strings.TrimSpace(sc.URL) != "" {
			u = &HTTPUpstream{URL: sc.URL}
		} else {
			u, err = NewStdioUpstream(ctx, sc.Command, sc.Args...)
			if err != nil {
				cleanupAll()
				return nil, fmt.Errorf("start server %q: %w", name, err)
			}
		}
		servers[name] = u
	}
	return NewMultiUpstream(servers), nil
}

// Call fans out lifecycle/discovery calls and routes tool/resource invocations to the owning server.
func (m *MultiUpstream) Call(ctx context.Context, msg Message) (Message, error) {
	switch msg.Method {
	case "initialize", "server/discover":
		return m.fanoutOpening(ctx, msg)
	case "tools/list":
		return m.fanoutToolsList(ctx, msg)
	case "tools/call":
		return m.routeToolCall(ctx, msg)
	case "resources/list":
		return m.fanoutResourcesList(ctx, msg)
	case "resources/read":
		return m.routeResourceRead(ctx, msg)
	default:
		if len(m.order) == 0 {
			return errorResponse(msg.ID, CodeInternal, "no upstream servers configured", nil), nil
		}
		return m.servers[m.order[0]].Call(ctx, msg)
	}
}

// Notify broadcasts JSON-RPC notifications (e.g. notifications/initialized) to all upstream servers.
func (m *MultiUpstream) Notify(ctx context.Context, msg Message) error {
	var firstErr error
	for _, name := range m.order {
		if err := m.servers[name].Notify(ctx, msg); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close shuts down every managed upstream server.
func (m *MultiUpstream) Close() error {
	var firstErr error
	for _, name := range m.order {
		if err := m.servers[name].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// fanoutOpening checks that every server is reachable and answers for all of them.
func (m *MultiUpstream) fanoutOpening(ctx context.Context, msg Message) (Message, error) {
	var wg sync.WaitGroup
	errs := make([]error, len(m.order))
	for i, name := range m.order {
		wg.Add(1)
		go func(idx int, srvName string) {
			defer wg.Done()
			_, errs[idx] = m.servers[srvName].Call(ctx, msg)
		}(i, name)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return Message{}, fmt.Errorf("start server %q: %w", m.order[i], err)
		}
	}
	capabilities := map[string]any{"tools": map[string]any{}, "resources": map[string]any{}}
	info := map[string]any{"name": "toolgate-router", "version": Version, "servers": m.order}
	if msg.Method == "server/discover" {
		return resultMessage(msg.ID, map[string]any{
			"supportedVersions": []string{modernVersion},
			"capabilities":      capabilities,
			"_meta":             map[string]any{metaServerInfo: map[string]any{"name": "toolgate-router", "version": Version}},
		}), nil
	}
	client, _ := parseObject(msg.Params)
	return resultMessage(msg.ID, map[string]any{
		"protocolVersion": negotiateLegacy(client.text("protocolVersion")),
		"capabilities":    capabilities,
		"serverInfo":      info,
	}), nil
}

func (m *MultiUpstream) fanoutToolsList(ctx context.Context, msg Message) (Message, error) {
	type srvTools struct {
		name  string
		tools []pinning.ToolDefinition
		err   error
	}
	results := make([]srvTools, len(m.order))
	var wg sync.WaitGroup

	for i, name := range m.order {
		wg.Add(1)
		go func(idx int, srvName string) {
			defer wg.Done()
			// All pages are read here, because one cursor cannot stand for several servers.
			params := object{}
			if incoming, ok := parseObject(msg.Params); ok && incoming["_meta"] != nil {
				params["_meta"] = incoming["_meta"]
			}
			tools, err := listTools(ctx, m.servers[srvName], params)
			if err != nil {
				results[idx] = srvTools{name: srvName, err: err}
				return
			}
			namespaced := make([]pinning.ToolDefinition, len(tools))
			for j, t := range tools {
				t.Name = srvName + namespaceSep + t.Name
				namespaced[j] = t
			}
			results[idx] = srvTools{name: srvName, tools: namespaced}
		}(i, name)
	}
	wg.Wait()

	var allTools []pinning.ToolDefinition
	for _, r := range results {
		if r.err != nil {
			return Message{}, fmt.Errorf("tools/list on server %q failed: %w", r.name, r.err)
		}
		allTools = append(allTools, r.tools...)
	}
	b, _ := json.Marshal(map[string]any{"tools": allTools})
	return Message{JSONRPC: "2.0", ID: msg.ID, Result: b}, nil
}

func (m *MultiUpstream) routeToolCall(ctx context.Context, msg Message) (Message, error) {
	params, ok := parseObject(msg.Params)
	if !ok {
		return errorResponse(msg.ID, -32602, "invalid tools/call params", nil), nil
	}
	name := params.text("name")
	srvName, rawTool, ok := strings.Cut(name, namespaceSep)
	if !ok {
		return errorResponse(msg.ID, -32602, fmt.Sprintf("tool %q must be namespaced as <server>__<tool>", name), nil), nil
	}
	upstream, exists := m.servers[srvName]
	if !exists {
		return errorResponse(msg.ID, -32602, fmt.Sprintf("unknown upstream MCP server %q", srvName), nil), nil
	}

	params["name"] = quoted(rawTool)
	forwarded := msg
	forwarded.Params = params.raw()
	return upstream.Call(ctx, forwarded)
}

func (m *MultiUpstream) fanoutResourcesList(ctx context.Context, msg Message) (Message, error) {
	var allResources []map[string]any
	for _, srvName := range m.order {
		resp, err := m.servers[srvName].Call(ctx, msg)
		if err != nil || resp.Error != nil {
			continue
		}
		var parsed struct {
			Resources []map[string]any `json:"resources"`
		}
		if err := json.Unmarshal(resp.Result, &parsed); err != nil {
			continue
		}
		for _, res := range parsed.Resources {
			if uri, ok := res["uri"].(string); ok {
				res["uri"] = srvName + "://" + uri
			}
			allResources = append(allResources, res)
		}
	}
	b, _ := json.Marshal(map[string]any{"resources": allResources})
	return Message{JSONRPC: "2.0", ID: msg.ID, Result: b}, nil
}

func (m *MultiUpstream) routeResourceRead(ctx context.Context, msg Message) (Message, error) {
	params, _ := parseObject(msg.Params)
	uri := params.text("uri")
	if uri == "" {
		return errorResponse(msg.ID, -32602, "invalid resources/read params", nil), nil
	}

	// Route "<server>://<original-uri>" to the owning server; fallback to first server.
	for _, srvName := range m.order {
		prefix := srvName + "://"
		if strings.HasPrefix(uri, prefix) {
			params["uri"] = quoted(strings.TrimPrefix(uri, prefix))
			forwarded := msg
			forwarded.Params = params.raw()
			return m.servers[srvName].Call(ctx, forwarded)
		}
	}
	if len(m.order) == 0 {
		return errorResponse(msg.ID, CodeInternal, "no upstream servers configured", nil), nil
	}
	return m.servers[m.order[0]].Call(ctx, msg)
}
