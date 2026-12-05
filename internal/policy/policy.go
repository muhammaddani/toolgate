// Package policy implements fail-closed YAML Policy-as-Code evaluation for MCP tool calls.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Action defines what toolgate does when a rule matches.
type Action string

const (
	ActionAllow           Action = "allow"
	ActionDeny            Action = "deny"
	ActionRequireApproval Action = "require_approval"
)

// RiskLevel classifies the severity of a matched rule.
type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

// Config represents the root toolgate.yaml configuration.
type Config struct {
	Version        int                     `yaml:"version"`
	Mode           string                  `yaml:"mode"` // enforce | audit-only
	FailClosed     bool                    `yaml:"fail_closed"`
	DefaultAction  Action                  `yaml:"default_action"` // deny | allow
	Servers        map[string]ServerConfig `yaml:"servers,omitempty"`
	Pinning        PinningConfig           `yaml:"pinning"`
	DLP            DLPConfig               `yaml:"dlp"`
	InjectionGuard InjectionGuardConfig    `yaml:"injection_guard"`
	RateLimits     RateLimitsConfig        `yaml:"rate_limits"`
	HITL           HITLConfig              `yaml:"hitl"`
	Rules          []Rule                  `yaml:"rules"`
}

// ServerConfig defines one upstream MCP server in multi-server aggregation mode.
type ServerConfig struct {
	Command string   `yaml:"command,omitempty"`
	Args    []string `yaml:"args,omitempty"`
	URL     string   `yaml:"url,omitempty"`
}

// PinningConfig controls cryptographic tool schema pinning.
type PinningConfig struct {
	Enabled                   bool   `yaml:"enabled"`
	Lockfile                  string `yaml:"lockfile"`
	OnMismatch                string `yaml:"on_mismatch"` // block | alert
	BlockPoisonedDescriptions bool   `yaml:"block_poisoned_descriptions"`
}

// DLPConfig controls bidirectional secret and PII scanning.
type DLPConfig struct {
	Enabled          bool    `yaml:"enabled"`
	CheckEntropy     bool    `yaml:"check_entropy"`
	EntropyThreshold float64 `yaml:"entropy_threshold"`
	OnRequestSecret  string  `yaml:"on_request_secret"`  // block | redact | alert
	OnResponseSecret string  `yaml:"on_response_secret"` // redact | block | alert
}

// InjectionGuardConfig controls indirect prompt-injection inspection on tool outputs.
type InjectionGuardConfig struct {
	Enabled             bool   `yaml:"enabled"`
	OnResponseInjection string `yaml:"on_response_injection"` // quarantine | tag | alert
}

// RateLimitsConfig configures per-agent/tool sliding-window limits.
type RateLimitsConfig struct {
	Default RateLimitRule            `yaml:"default"`
	Tools   map[string]RateLimitRule `yaml:"tools,omitempty"`
}

// RateLimitRule defines a requests-per-minute quota.
type RateLimitRule struct {
	RequestsPerMinute int `yaml:"requests_per_minute"`
}

// HITLConfig configures Human-in-the-Loop approval behavior.
type HITLConfig struct {
	DefaultTTLSeconds int            `yaml:"default_ttl_seconds"`
	WebhookURL        string         `yaml:"webhook_url"`
	Telegram          TelegramConfig `yaml:"telegram,omitempty"`
}

// TelegramConfig configures interactive Approve/Deny buttons via a Telegram Bot.
type TelegramConfig struct {
	BotToken string `yaml:"bot_token,omitempty"`
	ChatID   string `yaml:"chat_id,omitempty"`
}

// Rule represents one policy rule matching a tool glob and optional argument regexes.
type Rule struct {
	ID                 string            `yaml:"id"`
	Tool               string            `yaml:"tool"`
	MatchArgs          map[string]string `yaml:"match_args,omitempty"`
	Action             Action            `yaml:"action"`
	Risk               RiskLevel         `yaml:"risk"`
	Reason             string            `yaml:"reason"`
	ApprovalTTLSeconds int               `yaml:"approval_ttl_seconds,omitempty"`

	compiledArgs map[string]*regexp.Regexp
}

// Decision is the outcome of evaluating a tool call against the policy.
type Decision struct {
	Action      Action        `json:"action"`
	RuleID      string        `json:"rule_id"`
	Risk        RiskLevel     `json:"risk"`
	Reason      string        `json:"reason"`
	ApprovalTTL time.Duration `json:"approval_ttl"`
}

// Engine holds a validated, precompiled policy ready for concurrent evaluation.
type Engine struct {
	cfg Config
}

// LoadFile reads, parses, and strictly validates a toolgate.yaml file.
func LoadFile(filePath string) (*Engine, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", filePath, err)
	}
	return Parse(data)
}

// Parse parses YAML bytes into a validated Engine.
func Parse(data []byte) (*Engine, error) {
	cfg := Config{
		Version:       1,
		Mode:          "enforce",
		FailClosed:    true,
		DefaultAction: ActionDeny,
		Pinning: PinningConfig{
			Enabled:                   true,
			Lockfile:                  "./toolgate.lock.json",
			OnMismatch:                "block",
			BlockPoisonedDescriptions: true,
		},
		DLP: DLPConfig{
			Enabled:          true,
			CheckEntropy:     true,
			EntropyThreshold: 4.5,
			OnRequestSecret:  "block",
			OnResponseSecret: "redact",
		},
		InjectionGuard: InjectionGuardConfig{
			Enabled:             true,
			OnResponseInjection: "quarantine",
		},
		RateLimits: RateLimitsConfig{
			Default: RateLimitRule{RequestsPerMinute: 30},
		},
		HITL: HITLConfig{
			DefaultTTLSeconds: 60,
		},
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid policy YAML: %w", err)
	}
	if err := validateAndCompile(&cfg); err != nil {
		return nil, err
	}
	return &Engine{cfg: cfg}, nil
}

func validateAndCompile(cfg *Config) error {
	if cfg.Mode != "enforce" && cfg.Mode != "audit-only" {
		return fmt.Errorf("invalid mode %q: expected 'enforce' or 'audit-only'", cfg.Mode)
	}
	if cfg.DefaultAction != ActionAllow && cfg.DefaultAction != ActionDeny {
		return fmt.Errorf("invalid default_action %q: expected 'deny' or 'allow'", cfg.DefaultAction)
	}
	if cfg.HITL.DefaultTTLSeconds <= 0 {
		cfg.HITL.DefaultTTLSeconds = 60
	}

	for srvName, srv := range cfg.Servers {
		if strings.TrimSpace(srvName) == "" || strings.Contains(srvName, "__") {
			return fmt.Errorf("invalid server name %q: must be non-empty and not contain '__'", srvName)
		}
		if strings.TrimSpace(srv.Command) == "" && strings.TrimSpace(srv.URL) == "" {
			return fmt.Errorf("server %q must specify either 'command' or 'url'", srvName)
		}
	}

	seenIDs := make(map[string]struct{}, len(cfg.Rules))
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("rule #%d is missing required 'id'", i+1)
		}
		if _, exists := seenIDs[r.ID]; exists {
			return fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seenIDs[r.ID] = struct{}{}

		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("rule %q is missing required 'tool' pattern", r.ID)
		}
		if _, err := path.Match(r.Tool, "probe"); err != nil {
			return fmt.Errorf("rule %q has invalid tool glob %q: %w", r.ID, r.Tool, err)
		}
		switch r.Action {
		case ActionAllow, ActionDeny, ActionRequireApproval:
		default:
			return fmt.Errorf("rule %q has invalid action %q", r.ID, r.Action)
		}
		if r.Risk == "" {
			r.Risk = RiskMedium
		}

		r.compiledArgs = make(map[string]*regexp.Regexp, len(r.MatchArgs))
		for argKey, pattern := range r.MatchArgs {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("rule %q arg %q invalid regex %q: %w", r.ID, argKey, pattern, err)
			}
			r.compiledArgs[argKey] = re
		}
	}
	return nil
}

// Config returns a copy of the loaded configuration.
func (e *Engine) Config() Config {
	return e.cfg
}

// Evaluate determines the policy decision for a given tool invocation.
// Rules are evaluated top-to-bottom (first match wins); unmatched calls use default_action.
func (e *Engine) Evaluate(toolName string, args map[string]any) Decision {
	for _, r := range e.cfg.Rules {
		matched, err := path.Match(r.Tool, toolName)
		if err != nil || !matched {
			continue
		}
		if !matchArguments(r.compiledArgs, args) {
			continue
		}

		ttlSec := r.ApprovalTTLSeconds
		if ttlSec <= 0 {
			ttlSec = e.cfg.HITL.DefaultTTLSeconds
		}
		reason := r.Reason
		if reason == "" {
			reason = fmt.Sprintf("Matched rule %s (%s)", r.ID, r.Action)
		}
		return Decision{
			Action:      r.Action,
			RuleID:      r.ID,
			Risk:        r.Risk,
			Reason:      reason,
			ApprovalTTL: time.Duration(ttlSec) * time.Second,
		}
	}

	defaultRisk := RiskMedium
	defaultReason := "No rule matched; denied by zero-trust default_action."
	if e.cfg.DefaultAction == ActionAllow {
		defaultRisk = RiskLow
		defaultReason = "No rule matched; allowed by default_action."
	}
	return Decision{
		Action:      e.cfg.DefaultAction,
		RuleID:      "default",
		Risk:        defaultRisk,
		Reason:      defaultReason,
		ApprovalTTL: time.Duration(e.cfg.HITL.DefaultTTLSeconds) * time.Second,
	}
}

func matchArguments(compiled map[string]*regexp.Regexp, args map[string]any) bool {
	if len(compiled) == 0 {
		return true
	}
	for key, re := range compiled {
		val, ok := lookupArg(args, key)
		if !ok {
			return false
		}
		strVal := stringifyValue(val)
		if !re.MatchString(strVal) {
			return false
		}
	}
	return true
}

func lookupArg(args map[string]any, dottedKey string) (any, bool) {
	if args == nil {
		return nil, false
	}
	parts := strings.Split(dottedKey, ".")
	var current any = args
	for _, p := range parts {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[p]
		if !exists {
			return nil, false
		}
		current = next
	}
	return current, true
}

func stringifyValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(b)
	}
}

// ErrPolicyDenied is returned when an action is explicitly blocked by policy.
var ErrPolicyDenied = errors.New("blocked by security policy")
