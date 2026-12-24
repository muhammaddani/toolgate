// Interactive Telegram Bot HITL integration for mobile Approve/Deny workflows.
package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// TelegramBridge sends HITL approval cards with inline Approve/Deny buttons
// to a Telegram chat and polls callback queries to resolve pending approvals.
type TelegramBridge struct {
	botToken string
	chatID   string
	apiBase  string
	manager  *Manager
	client   *http.Client
}

// NewTelegramBridge creates a Telegram HITL bridge bound to a Manager.
func NewTelegramBridge(botToken, chatID string, manager *Manager) *TelegramBridge {
	return &TelegramBridge{
		botToken: botToken,
		chatID:   chatID,
		apiBase:  "https://api.telegram.org",
		manager:  manager,
		client:   &http.Client{Timeout: 35 * time.Second},
	}
}

// Start runs the approval notification subscriber and Telegram callback long-poller until ctx cancels.
func (t *TelegramBridge) Start(ctx context.Context) {
	if t.botToken == "" || t.chatID == "" {
		return
	}
	ch, unsub := t.manager.Subscribe()
	go func() {
		defer unsub()
		for {
			select {
			case <-ctx.Done():
				return
			case req := <-ch:
				if req.Status == StatusPending {
					_ = t.sendApprovalCard(ctx, req)
				}
			}
		}
	}()
	go t.pollCallbacks(ctx)
}

func (t *TelegramBridge) sendApprovalCard(ctx context.Context, req Request) error {
	text := fmt.Sprintf(
		"toolgate HITL Approval Required\nID: %s\nTool: %s\nRisk: %s\nRule: %s\nReason: %s\nArgs: %s",
		req.ID, req.ToolName, strings.ToUpper(req.Risk), req.RuleID, req.Reason, req.ArgsRedacted,
	)
	payload := map[string]any{
		"chat_id": t.chatID,
		"text":    text,
		"reply_markup": map[string]any{
			"inline_keyboard": [][]map[string]string{
				{
					{"text": "Approve", "callback_data": "approve:" + req.ID},
					{"text": "Deny", "callback_data": "deny:" + req.ID},
				},
			},
		},
	}
	return t.postJSON(ctx, "sendMessage", payload)
}

func (t *TelegramBridge) pollCallbacks(ctx context.Context) {
	var offset int64
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		url := fmt.Sprintf("%s/bot%s/getUpdates?timeout=25&allowed_updates=[\"callback_query\"]&offset=%d", t.apiBase, t.botToken, offset)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return
		}
		resp, err := t.client.Do(req)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}

		var updates struct {
			OK     bool `json:"ok"`
			Result []struct {
				UpdateID      int64 `json:"update_id"`
				CallbackQuery *struct {
					ID   string `json:"id"`
					Data string `json:"data"`
					From struct {
						Username string `json:"username"`
					} `json:"from"`
					Message struct {
						Chat telegramChat `json:"chat"`
					} `json:"message"`
				} `json:"callback_query"`
			} `json:"result"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&updates)
		_ = resp.Body.Close()

		for _, u := range updates.Result {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if u.CallbackQuery == nil || !t.isApprovalChat(u.CallbackQuery.Message.Chat) {
				continue
			}
			t.handleCallbackData(ctx, u.CallbackQuery.ID, u.CallbackQuery.Data, u.CallbackQuery.From.Username)
		}
	}
}

type telegramChat struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

// isApprovalChat accepts decisions only from the chat the operator configured.
func (t *TelegramBridge) isApprovalChat(c telegramChat) bool {
	if name, ok := strings.CutPrefix(t.chatID, "@"); ok {
		return name != "" && strings.EqualFold(name, c.Username)
	}
	return c.ID != 0 && strconv.FormatInt(c.ID, 10) == t.chatID
}

func (t *TelegramBridge) handleCallbackData(ctx context.Context, callbackID, data, username string) {
	action, reqID, ok := strings.Cut(data, ":")
	if !ok || (action != "approve" && action != "deny") {
		return
	}
	reviewer := "telegram"
	if username != "" {
		reviewer = "telegram:@" + username
	}
	_, err := t.manager.Decide(reqID, action == "approve", reviewer, action+" via Telegram Bot")
	ack := "Decision recorded: " + strings.ToUpper(action)
	if err != nil {
		ack = "Already resolved or expired"
	}
	_ = t.postJSON(ctx, "answerCallbackQuery", map[string]any{
		"callback_query_id": callbackID,
		"text":              ack,
	})
}

func (t *TelegramBridge) postJSON(ctx context.Context, method string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/bot%s/%s", t.apiBase, t.botToken, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}
