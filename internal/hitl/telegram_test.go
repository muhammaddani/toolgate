package hitl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestTelegramBridgeSendsCardAndResolvesCallback(t *testing.T) {
	var mu sync.Mutex
	var sentMethods []string

	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sentMethods = append(sentMethods, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []any{}})
	}))
	defer mockTG.Close()

	mgr := NewManager("")
	bridge := NewTelegramBridge("fake-token", "123456", mgr)
	bridge.apiBase = mockTG.URL

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var res Resolution
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res = mgr.RequestApproval(ctx, Request{
			AgentID:      "agent-tg",
			ToolName:     "db__query",
			ArgsRedacted: `{"sql":"DELETE FROM logs"}`,
			RuleID:       "approve-sql-mutations",
			Risk:         "high",
			Reason:       "mutation requires approval",
		}, 5*time.Second)
	}()

	var pending Request
	for i := 0; i < 40; i++ {
		if items := mgr.ListPending(); len(items) == 1 {
			pending = items[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pending.ID == "" {
		t.Fatal("pending approval did not appear")
	}

	if err := bridge.sendApprovalCard(ctx, pending); err != nil {
		t.Fatalf("sendApprovalCard: %v", err)
	}
	bridge.handleCallbackData(ctx, "cb-1", "approve:"+pending.ID, "dani_sec")

	wg.Wait()
	if res.Status != StatusApproved || res.Reviewer != "telegram:@dani_sec" {
		t.Fatalf("unexpected telegram resolution: %+v", res)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sentMethods) < 2 {
		t.Fatalf("expected sendMessage and answerCallbackQuery calls, got %v", sentMethods)
	}
}

func TestTelegramAcceptsOnlyConfiguredChat(t *testing.T) {
	byID := NewTelegramBridge("t", "-100123", NewManager(""))
	if !byID.isApprovalChat(telegramChat{ID: -100123}) || byID.isApprovalChat(telegramChat{ID: 999}) || byID.isApprovalChat(telegramChat{}) {
		t.Fatal("numeric chat ID check is wrong")
	}
	byName := NewTelegramBridge("t", "@ops", NewManager(""))
	if !byName.isApprovalChat(telegramChat{ID: 1, Username: "Ops"}) || byName.isApprovalChat(telegramChat{ID: 1, Username: "x"}) {
		t.Fatal("username chat check is wrong")
	}
}
