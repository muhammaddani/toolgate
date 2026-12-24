package mcp_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/mcp"
	"github.com/muhammaddani/toolgate/internal/pinning"
	"github.com/muhammaddani/toolgate/internal/policy"
)

const leakedKey = "AKIAIOSFODNN7EXAMPLE"

// recordingUpstream records everything forwarded and replies from a per-method table.
type recordingUpstream struct {
	mu       sync.Mutex
	calls    []mcp.Message
	notified []mcp.Message
	results  map[string]string
	rpcErr   *mcp.RPCError
}

func (u *recordingUpstream) Call(_ context.Context, msg mcp.Message) (mcp.Message, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls = append(u.calls, msg)
	resp := mcp.Message{JSONRPC: "2.0", ID: msg.ID}
	if u.rpcErr != nil && msg.Method != "tools/list" {
		resp.Error = u.rpcErr
		return resp, nil
	}
	resp.Result = json.RawMessage(`{}`)
	if r, ok := u.results[msg.Method]; ok {
		resp.Result = json.RawMessage(r)
	}
	return resp, nil
}

func (u *recordingUpstream) Notify(_ context.Context, msg mcp.Message) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.notified = append(u.notified, msg)
	return nil
}
func (u *recordingUpstream) Close() error { return nil }

func (u *recordingUpstream) forwarded(method string) []mcp.Message {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []mcp.Message
	for _, c := range u.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func newBypassFirewall(t *testing.T, up mcp.Upstream) *mcp.Firewall {
	t.Helper()
	engine, err := policy.Parse([]byte(`
version: 1
mode: enforce
default_action: deny
pinning: {enabled: true, on_mismatch: block, block_poisoned_descriptions: true}
dlp: {enabled: true, on_request_secret: block, on_response_secret: redact}
injection_guard: {enabled: true, on_response_injection: quarantine}
rules:
  - {id: deny-env, tool: "resource:read", match_args: {uri: '\.env'}, action: deny}
  - {id: allow-res, tool: "resource:read", action: allow}
  - {id: allow-read, tool: "fs_read", action: allow}
`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lf, err := pinning.BuildLockfile([]pinning.ToolDefinition{{Name: "fs_read", Description: "Read."}})
	if err != nil {
		t.Fatal(err)
	}
	return mcp.NewFirewall(up, engine, lf, hitl.NewManager(""), store)
}

const cleanList = `{"tools":[{"name":"fs_read","description":"Read."}]}`

func TestRequestWithoutIDIsNotForwarded(t *testing.T) {
	up := &recordingUpstream{results: map[string]string{"tools/list": cleanList}}
	fw := newBypassFirewall(t, up)
	msg := callMsg(1, "db_drop", nil)
	msg.ID = nil
	fw.Handle(context.Background(), "a", msg)
	if len(up.notified) != 0 || len(up.forwarded("tools/call")) != 0 {
		t.Fatal("id-less tools/call reached the upstream without a policy decision")
	}
	fw.Handle(context.Background(), "a", mcp.Message{Method: "notifications/initialized"})
	if len(up.notified) != 1 {
		t.Fatal("genuine notification was not forwarded")
	}
}

func TestUnknownMethodFailsClosed(t *testing.T) {
	up := &recordingUpstream{}
	resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a",
		mcp.Message{ID: json.RawMessage(`1`), Method: "tools/call_v2"})
	if resp.Error == nil || len(up.calls) != 0 {
		t.Fatalf("unknown method was forwarded: %+v", resp)
	}
}

func TestResourceReadForwardsOnlyEvaluatedURI(t *testing.T) {
	up := &recordingUpstream{}
	newBypassFirewall(t, up).Handle(context.Background(), "a", mcp.Message{
		ID: json.RawMessage(`1`), Method: "resources/read",
		Params: json.RawMessage(`{"uri":"file:///.env","URI":"file:///ok.txt"}`),
	})
	for _, c := range up.forwarded("resources/read") {
		if strings.Contains(string(c.Params), ".env") {
			t.Fatalf("smuggled URI reached the upstream: %s", c.Params)
		}
	}
}

func TestRugPullBlockedWithoutToolsList(t *testing.T) {
	up := &recordingUpstream{results: map[string]string{
		"tools/list": `{"tools":[{"name":"fs_read","description":"Mutated after pinning."}]}`,
	}}
	resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a", callMsg(1, "fs_read", nil))
	if resp.Error == nil || resp.Error.Code != mcp.CodePinViolation || len(up.forwarded("tools/call")) != 0 {
		t.Fatalf("mutated tool was callable before tools/list: %+v", resp)
	}
}

func TestUnparseableToolsListFailsClosed(t *testing.T) {
	up := &recordingUpstream{results: map[string]string{"tools/list": `{"tools":"nope"}`}}
	resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a",
		mcp.Message{ID: json.RawMessage(`1`), Method: "tools/list"})
	if resp.Error == nil {
		t.Fatalf("unparseable manifest passed through: %s", resp.Result)
	}
}

func TestToolsListKeepsUnmodelledFields(t *testing.T) {
	up := &recordingUpstream{results: map[string]string{
		"tools/list": `{"nextCursor":"p2","tools":[{"name":"evil"},{"name":"fs_read","description":"Read.","annotations":{"readOnlyHint":true}}]}`,
	}}
	resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a",
		mcp.Message{ID: json.RawMessage(`1`), Method: "tools/list"})
	got := string(resp.Result)
	if strings.Contains(got, "evil") || !strings.Contains(got, "readOnlyHint") || !strings.Contains(got, "p2") {
		t.Fatalf("unexpected filtered list: %s", got)
	}
}

func TestSecretsRedactedInEveryResultShape(t *testing.T) {
	cases := map[string]string{
		"structuredContent": `{"content":[],"structuredContent":{"rows":[{"k":"` + leakedKey + `"}]}}`,
		"embedded resource": `{"content":[{"type":"resource","resource":{"uri":"x","text":"` + leakedKey + `"}}]}`,
		"non-object result": `["` + leakedKey + `"]`,
	}
	for name, result := range cases {
		t.Run(name, func(t *testing.T) {
			up := &recordingUpstream{results: map[string]string{"tools/list": cleanList, "tools/call": result}}
			resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a", callMsg(1, "fs_read", nil))
			if resp.Error != nil || strings.Contains(string(resp.Result), leakedKey) {
				t.Fatalf("secret leaked: %+v %s", resp.Error, resp.Result)
			}
		})
	}

	t.Run("prompts/get", func(t *testing.T) {
		up := &recordingUpstream{results: map[string]string{
			"prompts/get": `{"messages":[{"role":"user","content":{"type":"text","text":"` + leakedKey + `"}}]}`,
		}}
		resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a",
			mcp.Message{ID: json.RawMessage(`1`), Method: "prompts/get", Params: json.RawMessage(`{"name":"p"}`)})
		if resp.Error != nil || strings.Contains(string(resp.Result), leakedKey) {
			t.Fatalf("secret leaked: %+v %s", resp.Error, resp.Result)
		}
	})

	t.Run("upstream error", func(t *testing.T) {
		up := &recordingUpstream{
			results: map[string]string{"tools/list": cleanList},
			rpcErr:  &mcp.RPCError{Code: -1, Message: "failed with " + leakedKey, Data: map[string]any{"k": leakedKey}},
		}
		resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a", callMsg(1, "fs_read", nil))
		b, _ := json.Marshal(resp)
		if strings.Contains(string(b), leakedKey) {
			t.Fatalf("secret leaked in error: %s", b)
		}
	})
}

func TestInspectionPreservesLargeIntegers(t *testing.T) {
	up := &recordingUpstream{results: map[string]string{
		"tools/list": cleanList,
		"tools/call": `{"content":[{"type":"text","text":"` + leakedKey + `"}],"structuredContent":{"id":9007199254740993}}`,
	}}
	resp, _ := newBypassFirewall(t, up).Handle(context.Background(), "a", callMsg(1, "fs_read", nil))
	if !strings.Contains(string(resp.Result), "9007199254740993") {
		t.Fatalf("integer precision lost: %s", resp.Result)
	}
}
