// Package hitl implements a concurrent Human-in-the-Loop approval queue with bounded TTLs.
package hitl

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Status tracks the lifecycle of an approval request.
type Status string

const (
	StatusPending  Status = "PENDING"
	StatusApproved Status = "APPROVED"
	StatusDenied   Status = "DENIED"
	StatusExpired  Status = "EXPIRED"
)

// Request represents a tool call awaiting human review.
type Request struct {
	ID           string    `json:"id"`
	AgentID      string    `json:"agent_id"`
	ToolName     string    `json:"tool_name"`
	ArgsRedacted string    `json:"args_redacted"`
	RuleID       string    `json:"rule_id"`
	Risk         string    `json:"risk"`
	Reason       string    `json:"reason"`
	Status       Status    `json:"status"`
	Reviewer     string    `json:"reviewer,omitempty"`
	DecisionNote string    `json:"decision_note,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Resolution is returned to the blocked proxy goroutine once reviewed or expired.
type Resolution struct {
	Status       Status
	Reviewer     string
	DecisionNote string
}

type pendingEntry struct {
	req Request
	ch  chan Resolution
}

// Manager coordinates pending approval requests, SSE subscribers, and optional webhooks.
type Manager struct {
	mu          sync.Mutex
	pending     map[string]*pendingEntry
	history     []Request
	subscribers map[chan Request]struct{}
	webhookURL  string
	httpClient  *http.Client
}

// NewManager creates a new HITL approval manager.
func NewManager(webhookURL string) *Manager {
	return &Manager{
		pending:     make(map[string]*pendingEntry),
		subscribers: make(map[chan Request]struct{}),
		webhookURL:  webhookURL,
		httpClient:  &http.Client{Timeout: 5 * time.Second},
	}
}

// RequestApproval registers a pending approval and blocks until approved, denied, or TTL expires.
func (m *Manager) RequestApproval(ctx context.Context, req Request, ttl time.Duration) Resolution {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	now := time.Now().UTC()
	req.ID = generateID()
	req.Status = StatusPending
	req.CreatedAt = now
	req.ExpiresAt = now.Add(ttl)

	entry := &pendingEntry{
		req: req,
		ch:  make(chan Resolution, 1),
	}

	m.mu.Lock()
	m.pending[req.ID] = entry
	m.broadcastLocked(req)
	m.mu.Unlock()

	if m.webhookURL != "" {
		go m.sendWebhook(req)
	}

	timerCtx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()

	select {
	case res := <-entry.ch:
		return res
	case <-timerCtx.Done():
		m.mu.Lock()
		if cur, exists := m.pending[req.ID]; exists {
			delete(m.pending, req.ID)
			cur.req.Status = StatusExpired
			cur.req.DecisionNote = "Approval timed out (fail-closed)"
			m.recordHistoryLocked(cur.req)
			m.broadcastLocked(cur.req)
		}
		m.mu.Unlock()
		return Resolution{
			Status:       StatusExpired,
			DecisionNote: "Approval timed out (fail-closed)",
		}
	}
}

// Decide resolves a pending approval request as APPROVED or DENIED.
func (m *Manager) Decide(id string, approve bool, reviewer, note string) (Request, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, exists := m.pending[id]
	if !exists {
		return Request{}, errors.New("approval request not found or already resolved")
	}
	delete(m.pending, id)

	if reviewer == "" {
		reviewer = "operator"
	}
	status := StatusDenied
	if approve {
		status = StatusApproved
	}

	entry.req.Status = status
	entry.req.Reviewer = reviewer
	entry.req.DecisionNote = note
	m.recordHistoryLocked(entry.req)
	m.broadcastLocked(entry.req)

	entry.ch <- Resolution{
		Status:       status,
		Reviewer:     reviewer,
		DecisionNote: note,
	}
	return entry.req, nil
}

// ListPending returns all currently awaiting approval requests sorted oldest-first.
func (m *Manager) ListPending() []Request {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]Request, 0, len(m.pending))
	for _, entry := range m.pending {
		out = append(out, entry.req)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Subscribe returns a channel receiving real-time approval state updates and an unsubscribe function.
func (m *Manager) Subscribe() (<-chan Request, func()) {
	ch := make(chan Request, 16)
	m.mu.Lock()
	m.subscribers[ch] = struct{}{}
	m.mu.Unlock()

	unsub := func() {
		m.mu.Lock()
		delete(m.subscribers, ch)
		m.mu.Unlock()
	}
	return ch, unsub
}

func (m *Manager) broadcastLocked(req Request) {
	for ch := range m.subscribers {
		select {
		case ch <- req:
		default:
		}
	}
}

func (m *Manager) recordHistoryLocked(req Request) {
	m.history = append(m.history, req)
	if len(m.history) > 200 {
		m.history = m.history[len(m.history)-200:]
	}
}

func (m *Manager) sendWebhook(req Request) {
	payload := map[string]any{
		"text": fmt.Sprintf(
			"[toolgate HITL] Approval required (%s) for tool `%s` (rule `%s`, risk `%s`): %s",
			req.ID, req.ToolName, req.RuleID, req.Risk, req.ArgsRedacted,
		),
		"approval": req,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	resp, err := m.httpClient.Post(m.webhookURL, "application/json", bytes.NewReader(body))
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func generateID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "apr_" + hex.EncodeToString(b)
}
