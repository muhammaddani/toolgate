package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/mcp"
	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
)

// These tests put toolgate between a client and a server of the official Go SDK, in every
// combination of protocol revisions and transports.

const (
	modern = "2026-07-28"
	legacy = "2025-06-18"
)

type echoInput struct {
	Text   string `json:"text"`
	Region string `json:"region,omitempty"`
}

func sdkServer() *sdk.Server {
	srv := sdk.NewServer(&sdk.Implementation{Name: "sdk-server", Version: "1.0.0"}, &sdk.ServerOptions{
		Instructions: "Use echo to repeat text.",
	})
	sdk.AddTool(srv, &sdk.Tool{
		Name:        "echo",
		Description: "Repeat text.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"},"region":{"type":"string","x-mcp-header":"Region"}},"required":["text"]}`),
	}, func(ctx context.Context, req *sdk.CallToolRequest, in echoInput) (*sdk.CallToolResult, any, error) {
		_ = req.Session.NotifyProgress(ctx, &sdk.ProgressNotificationParams{ProgressToken: "p", Progress: 1})
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "echo: " + in.Text}}}, nil, nil
	})
	sdk.AddTool(srv, &sdk.Tool{Name: "ask", Description: "Ask for a name."},
		func(_ context.Context, req *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, any, error) {
			answer, ok := req.Params.InputResponses["name"].(*sdk.ElicitResult)
			if !ok {
				return &sdk.CallToolResult{
					InputRequests: sdk.InputRequestMap{"name": &sdk.ElicitParams{
						Message:         "Your name? The key AKIAIOSFODNN7EXAMPLE leaked.",
						RequestedSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}}}`),
					}},
					RequestState: "opaque-4f9Kq27LmZx81TbVw6RyNc3HsJd5",
				}, nil, nil
			}
			name, _ := answer.Content["name"].(string)
			return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "hello " + name + " " + req.Params.RequestState}}}, nil, nil
		})
	srv.AddResource(&sdk.Resource{Name: "note", URI: "file:///note.txt"},
		func(_ context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
			return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{{URI: req.Params.URI, Text: "note text"}}}, nil
		})
	return srv
}

// startUpstream serves the SDK server over HTTP and hides one of the two protocol families.
func startUpstream(t *testing.T, version string, jsonOnly bool) *mcp.HTTPUpstream {
	t.Helper()
	srv := sdkServer()
	handler := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, &sdk.StreamableHTTPOptions{JSONResponse: jsonOnly, Stateless: version == modern})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		isModern := r.Header.Get("Mcp-Protocol-Version") == modern
		if version == legacy && isModern {
			http.Error(w, "Bad Request: unsupported protocol version", http.StatusBadRequest)
			return
		}
		if version == modern && !isModern {
			http.Error(w, "missing headers", http.StatusBadRequest)
			return
		}
		if version == legacy && r.Method == http.MethodPost && !bytes.Contains(body, []byte(`"initialize"`)) && r.Header.Get("Mcp-Session-Id") == "" {
			t.Errorf("request without a session: %s", body)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	up := &mcp.HTTPUpstream{URL: ts.URL}
	t.Cleanup(func() { _ = up.Close() })
	return up
}

func interopFirewall(t *testing.T, up mcp.Upstream) *mcp.Firewall {
	t.Helper()
	engine, err := policy.Parse([]byte(`
version: 1
mode: enforce
default_action: deny
pinning: {enabled: true, on_mismatch: block, block_poisoned_descriptions: true}
dlp: {enabled: true, check_entropy: true, on_request_secret: block, on_response_secret: redact}
injection_guard: {enabled: true, on_response_injection: quarantine}
rate_limits: {default: {requests_per_minute: 1000}}
rules:
  - {id: deny-secret, tool: "*echo", match_args: {text: 'forbidden'}, action: deny}
  - {id: allow, tool: "*", action: allow}
`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	adapted := mcp.Adapt(up)
	tools, err := mcp.FetchTools(context.Background(), adapted)
	if err != nil {
		t.Fatalf("pin: %v", err)
	}
	if len(tools) == 0 {
		t.Fatal("pin found no tools")
	}
	lf, err := pinning.BuildLockfile(tools)
	if err != nil {
		t.Fatal(err)
	}
	return mcp.NewFirewall(adapted, engine, lf, hitl.NewManager(""), store)
}

func sdkClient(version string) (*sdk.Client, *sdk.ClientSessionOptions) {
	client := sdk.NewClient(&sdk.Implementation{Name: "sdk-client", Version: "1.0.0"}, &sdk.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *sdk.ElicitRequest) (*sdk.ElicitResult, error) {
			if strings.Contains(req.Params.Message, leakedKey) {
				return &sdk.ElicitResult{Action: "decline"}, nil
			}
			return &sdk.ElicitResult{Action: "accept", Content: map[string]any{"name": "Ayu"}}, nil
		},
	})
	return client, &sdk.ClientSessionOptions{ProtocolVersion: version}
}

func textOf(t *testing.T, res *sdk.CallToolResult, err error) string {
	t.Helper()
	if err != nil {
		t.Fatalf("tools/call: %v", err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("unexpected content: %+v", res)
	}
	return res.Content[0].(*sdk.TextContent).Text
}

func TestInteropWithOfficialSDK(t *testing.T) {
	for _, clientVersion := range []string{modern, legacy} {
		for _, serverVersion := range []string{modern, legacy} {
			for _, clientTransport := range []string{"http", "stdio"} {
				for _, serverFormat := range []string{"sse", "json"} {
					name := "client=" + clientVersion + "/server=" + serverVersion + "/" + clientTransport + "/" + serverFormat
					t.Run(name, func(t *testing.T) {
						ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
						defer cancel()
						fw := interopFirewall(t, startUpstream(t, serverVersion, serverFormat == "json"))

						var transport sdk.Transport
						if clientTransport == "http" {
							ts := httptest.NewServer(fw.HTTPHandler("agent"))
							defer ts.Close()
							transport = &sdk.StreamableClientTransport{Endpoint: ts.URL}
						} else {
							serverIn, clientOut := io.Pipe()
							clientIn, serverOut := io.Pipe()
							go func() { _ = fw.ServeStdio(ctx, serverIn, serverOut, "agent") }()
							transport = &sdk.IOTransport{Reader: clientIn, Writer: clientOut}
						}
						client, opts := sdkClient(clientVersion)
						session, err := client.Connect(ctx, transport, opts)
						if err != nil {
							t.Fatalf("connect: %v", err)
						}
						defer session.Close()

						init := session.InitializeResult()
						if init.ProtocolVersion != clientVersion {
							t.Errorf("negotiated %s, want %s", init.ProtocolVersion, clientVersion)
						}
						if init.Instructions != "Use echo to repeat text." || init.ServerInfo.Name != "sdk-server" {
							t.Errorf("server details were lost: %+v", init)
						}
						list, err := session.ListTools(ctx, nil)
						if err != nil || len(list.Tools) != 2 {
							t.Fatalf("tools/list: %v %+v", err, list)
						}
						res, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hi", "region": "Jawa Barat 世界"}})
						if got := textOf(t, res, err); got != "echo: hi" {
							t.Errorf("got %q", got)
						}
						if _, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "forbidden"}}); err == nil {
							t.Error("a denied call was executed")
						}
						read, err := session.ReadResource(ctx, &sdk.ReadResourceParams{URI: "file:///note.txt"})
						if err != nil || read.Contents[0].Text != "note text" {
							t.Errorf("resources/read: %v %+v", err, read)
						}
					})
				}
			}
		}
	}
}

func TestServerQuestionsReachTheClientAndComeBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	fw := interopFirewall(t, startUpstream(t, modern, false))
	ts := httptest.NewServer(fw.HTTPHandler("agent"))
	defer ts.Close()
	client, opts := sdkClient(modern)
	session, err := client.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: ts.URL}, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	res, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "ask"})
	// The leaked key is redacted, so the client accepts. The opaque state comes back unchanged
	// to the server; in the final text it is ordinary output and may be redacted.
	if got := textOf(t, res, err); !strings.HasPrefix(got, "hello Ayu ") || got == "hello Ayu " {
		t.Fatalf("got %q", got)
	}
}

func TestRouterJoinsServersOfDifferentRevisions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	router := mcp.NewMultiUpstream(map[string]mcp.Upstream{
		"new": startUpstream(t, modern, false),
		"old": startUpstream(t, legacy, false),
	})
	fw := interopFirewall(t, router)
	ts := httptest.NewServer(fw.HTTPHandler("agent"))
	defer ts.Close()
	for _, version := range []string{modern, legacy} {
		client, opts := sdkClient(version)
		session, err := client.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: ts.URL}, opts)
		if err != nil {
			t.Fatalf("%s: %v", version, err)
		}
		if got := session.InitializeResult().ProtocolVersion; got != version {
			t.Errorf("negotiated %s, want %s", got, version)
		}
		for _, name := range []string{"new__echo", "old__echo"} {
			res, err := session.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: map[string]any{"text": name, "region": "id"}})
			if got := textOf(t, res, err); got != "echo: "+name {
				t.Errorf("got %q", got)
			}
		}
		_ = session.Close()
	}
}
