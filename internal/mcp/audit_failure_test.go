package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/muhammaddani/toolgate/internal/audit"
	"github.com/muhammaddani/toolgate/internal/hitl"
	"github.com/muhammaddani/toolgate/internal/mcp"
	"github.com/muhammaddani/toolgate/internal/policy"
)

// hookUpstream runs hook when a request reaches the upstream server, except for pin checks.
type hookUpstream struct {
	recordingUpstream
	hook func() error
}

func (u *hookUpstream) Call(ctx context.Context, msg mcp.Message) (mcp.Message, error) {
	resp, err := u.recordingUpstream.Call(ctx, msg)
	if u.hook != nil && msg.Method != "tools/list" {
		if hookErr := u.hook(); hookErr != nil {
			return mcp.Message{}, hookErr
		}
	}
	return resp, err
}

func newAuditFirewall(t *testing.T, up mcp.Upstream, settings string) (*mcp.Firewall, *audit.Store, *hitl.Manager) {
	t.Helper()
	engine, err := policy.Parse([]byte("version: 1\n" + settings + `
default_action: deny
rules:
  - {id: allow-res, tool: "resource:read", action: allow}
  - {id: allow-read, tool: "fs_read", action: allow}
  - {id: approve-sql, tool: "db_query", action: require_approval}
`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	manager := hitl.NewManager("")
	return mcp.NewFirewall(up, engine, nil, manager, store), store, manager
}

func request(method, params string) mcp.Message {
	return mcp.Message{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: method, Params: json.RawMessage(params)}
}

var auditedRequests = []mcp.Message{
	request("tools/call", `{"name":"fs_read","arguments":{"path":"a"}}`),
	request("resources/read", `{"uri":"file:///a"}`),
}

func requireAuditFailure(t *testing.T, resp mcp.Message, forwarded bool) {
	t.Helper()
	if resp.Error == nil || resp.Error.Code != mcp.CodeAuditFailed || resp.Result != nil {
		t.Fatalf("expected CodeAuditFailed without a result, got %+v (error %+v)", resp, resp.Error)
	}
	if got := fmt.Sprint(resp.Error.Data); got != fmt.Sprintf("map[forwarded:%t]", forwarded) {
		t.Fatalf("expected forwarded=%t, got %s", forwarded, got)
	}
}

func TestNothingRunsWhenAuditCannotBeWritten(t *testing.T) {
	for _, msg := range auditedRequests {
		t.Run(msg.Method, func(t *testing.T) {
			up := &recordingUpstream{}
			fw, store, _ := newAuditFirewall(t, up, "mode: enforce")
			_ = store.Close()

			resp, _ := fw.Handle(context.Background(), "agent", msg)
			requireAuditFailure(t, resp, false)
			if n := len(up.forwarded(msg.Method)); n != 0 {
				t.Fatalf("request reached the upstream %d time(s) without an audit entry", n)
			}
		})
	}
}

func TestResponseWithheldWhenOutcomeCannotBeWritten(t *testing.T) {
	outcomes := map[string]*hookUpstream{
		"success": {recordingUpstream: recordingUpstream{results: map[string]string{
			"tools/call":     `{"content":[{"type":"text","text":"unaudited"}]}`,
			"resources/read": `{"contents":[{"uri":"file:///a","text":"unaudited"}]}`,
			"prompts/get":    `{"messages":[{"role":"user","content":{"type":"text","text":"unaudited"}}]}`,
		}}},
		"upstream error": {recordingUpstream: recordingUpstream{rpcErr: &mcp.RPCError{Code: 1, Message: "unaudited"}}},
	}
	for name, up := range outcomes {
		requests := auditedRequests
		if name == "success" {
			requests = append([]mcp.Message{request("prompts/get", `{"name":"p"}`)}, requests...)
		}
		for _, msg := range requests {
			t.Run(name+" "+msg.Method, func(t *testing.T) {
				fw, store, _ := newAuditFirewall(t, up, "mode: enforce")
				up.hook = store.Close
				resp, _ := fw.Handle(context.Background(), "agent", msg)
				requireAuditFailure(t, resp, true)
				if strings.Contains(resp.Error.Message, "unaudited") {
					t.Fatalf("upstream output leaked: %s", resp.Error.Message)
				}
			})
		}
	}
}

func TestOperatorIsNotAskedWhenAuditCannotBeWritten(t *testing.T) {
	up := &recordingUpstream{}
	fw, store, manager := newAuditFirewall(t, up, "mode: enforce")
	_ = store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, _ := fw.Handle(ctx, "agent", callMsg(1, "db_query", map[string]any{"sql": "DELETE FROM t"}))
	requireAuditFailure(t, resp, false)
	if ctx.Err() != nil || len(manager.ListPending()) != 0 {
		t.Fatal("the call waited for an approval that could not be recorded")
	}
}

func TestAuditFailureDoesNotBlockWhenConfiguredToContinue(t *testing.T) {
	for _, settings := range []string{"mode: audit-only", "mode: enforce\nfail_closed: false"} {
		for _, msg := range auditedRequests {
			t.Run(settings+" "+msg.Method, func(t *testing.T) {
				up := &recordingUpstream{}
				fw, store, _ := newAuditFirewall(t, up, settings)
				_ = store.Close()
				resp, _ := fw.Handle(context.Background(), "agent", msg)
				if resp.Error != nil || len(up.forwarded(msg.Method)) != 1 {
					t.Fatalf("expected the request to go through, got %+v", resp.Error)
				}
			})
		}
	}
}

func TestCallIsRecordedBeforeItRuns(t *testing.T) {
	for _, msg := range auditedRequests {
		t.Run(msg.Method, func(t *testing.T) {
			up := &hookUpstream{}
			fw, store, _ := newAuditFirewall(t, up, "mode: enforce")
			decisions := func() string {
				events, err := store.List(10)
				if err != nil {
					t.Fatal(err)
				}
				var out []string
				for _, ev := range events {
					out = append([]string{ev.Decision}, out...)
				}
				return strings.Join(out, " ")
			}

			var during string
			up.hook = func() error { during = decisions(); return errors.New("connection lost") }
			if resp, _ := fw.Handle(context.Background(), "agent", msg); resp.Error == nil || resp.Error.Code != mcp.CodeInternal {
				t.Fatalf("expected the upstream failure, got %+v", resp)
			}
			if during != "FORWARDED" {
				t.Fatalf("audit log while the upstream ran: %q", during)
			}
			if after := decisions(); after != "FORWARDED UPSTREAM_ERROR" {
				t.Fatalf("audit log after a lost connection: %q", after)
			}
		})
	}
}
