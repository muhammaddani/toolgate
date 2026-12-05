package dlp

import (
	"strings"
	"testing"
)

func TestDLPDetectsAndRedactsSecrets(t *testing.T) {
	scanner := NewScanner(true, 4.5)
	sample := "Keys: AKIAIOSFODNN7EXAMPLE and postgres://admin:TopSecret123@db.local:5432/app"

	redacted, matches := scanner.Redact(sample)
	if len(matches) < 2 {
		t.Fatalf("expected at least 2 DLP matches, got %+v", matches)
	}
	if strings.Contains(redacted, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(redacted, "TopSecret123") {
		t.Fatalf("secrets were not fully redacted: %s", redacted)
	}
	if !strings.Contains(redacted, "[REDACTED:aws_access_key]") {
		t.Fatalf("missing aws redaction marker: %s", redacted)
	}
}

func TestScanAndRedactNestedArgs(t *testing.T) {
	scanner := NewScanner(false, 4.5)
	args := map[string]any{
		"note": "safe text",
		"nested": map[string]any{
			"token": "ghp_1234567890abcdefghij1234567890abcd",
		},
	}
	redVal, matches := scanner.ScanAndRedactValue(args)
	if len(matches) != 1 || matches[0].Type != "github_token" {
		t.Fatalf("expected github_token match, got %+v", matches)
	}
	redMap := redVal.(map[string]any)
	nested := redMap["nested"].(map[string]any)
	if nested["token"] != "[REDACTED:github_token]" {
		t.Fatalf("expected redacted token, got %v", nested["token"])
	}
}
