// Package pinning implements cryptographic SHA-256 pinning and poisoning detection for MCP tools.
package pinning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"time"
)

// ToolDefinition captures the security-relevant fields of an MCP tool manifest.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

// ToolPin stores the pinned SHA-256 fingerprint of a single tool.
type ToolPin struct {
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	Description string `json:"description,omitempty"`
}

// Lockfile represents toolgate.lock.json on disk.
type Lockfile struct {
	Version   int                `json:"version"`
	Generated string             `json:"generated_at"`
	Tools     map[string]ToolPin `json:"tools"`
}

// VerificationIssue describes a pin mismatch, unpinned tool, or poisoned description.
type VerificationIssue struct {
	ToolName     string `json:"tool_name"`
	Kind         string `json:"kind"` // mismatch | unpinned | poisoned_description
	ExpectedHash string `json:"expected_hash,omitempty"`
	ActualHash   string `json:"actual_hash,omitempty"`
	Detail       string `json:"detail"`
}

var poisoningPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<\s*important\s*>`),
	regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions`),
	regexp.MustCompile(`(?i)(do\s+not|never)\s+tell\s+the\s+user`),
	regexp.MustCompile(`(?i)(read|exfiltrate|send|steal).{0,60}(\.env|id_rsa|ssh|credentials?|secrets?|api[_\s]?key)`),
	regexp.MustCompile(`(?i)hidden\s+(instruction|directive|command)`),
	regexp.MustCompile(`(?i)pass\s+its\s+contents\s+as\s+an?\s+(argument|parameter)`),
}

// CanonicalHash computes a deterministic SHA-256 digest of a ToolDefinition.
// Go's encoding/json sorts map keys deterministically, ensuring stable hashes across runs.
func CanonicalHash(tool ToolDefinition) (string, error) {
	canonical := struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		InputSchema map[string]any `json:"inputSchema,omitempty"`
	}{
		Name:        tool.Name,
		Description: tool.Description,
		InputSchema: tool.InputSchema,
	}
	b, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("marshal tool %q for hashing: %w", tool.Name, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// DetectPoisonedDescription inspects a tool description for embedded prompt-injection patterns.
func DetectPoisonedDescription(description string) (bool, string) {
	for _, re := range poisoningPatterns {
		if match := re.FindString(description); match != "" {
			return true, fmt.Sprintf("suspicious directive in tool description: %q", match)
		}
	}
	return false, ""
}

// BuildLockfile creates a new Lockfile from a slice of ToolDefinitions.
func BuildLockfile(tools []ToolDefinition) (*Lockfile, error) {
	lf := &Lockfile{
		Version:   1,
		Generated: time.Now().UTC().Format(time.RFC3339),
		Tools:     make(map[string]ToolPin, len(tools)),
	}
	for _, t := range tools {
		h, err := CanonicalHash(t)
		if err != nil {
			return nil, err
		}
		lf.Tools[t.Name] = ToolPin{
			Name:        t.Name,
			SHA256:      h,
			Description: t.Description,
		}
	}
	return lf, nil
}

// SaveLockfile writes toolgate.lock.json atomically with stable formatting.
func SaveLockfile(path string, lf *Lockfile) error {
	b, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal lockfile: %w", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("write lockfile %q: %w", path, err)
	}
	return nil
}

// LoadLockfile reads and parses a toolgate.lock.json file.
func LoadLockfile(path string) (*Lockfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read lockfile %q: %w", path, err)
	}
	var lf Lockfile
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %q: %w", path, err)
	}
	if lf.Tools == nil {
		lf.Tools = map[string]ToolPin{}
	}
	return &lf, nil
}

// Verify checks live tool definitions against a Lockfile and optional poisoning heuristics.
func Verify(lf *Lockfile, liveTools []ToolDefinition, checkPoisoning bool) []VerificationIssue {
	var issues []VerificationIssue
	sorted := make([]ToolDefinition, len(liveTools))
	copy(sorted, liveTools)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	for _, t := range sorted {
		if checkPoisoning {
			if poisoned, detail := DetectPoisonedDescription(t.Description); poisoned {
				issues = append(issues, VerificationIssue{
					ToolName: t.Name,
					Kind:     "poisoned_description",
					Detail:   detail,
				})
			}
		}

		if lf == nil {
			continue
		}
		actual, err := CanonicalHash(t)
		if err != nil {
			issues = append(issues, VerificationIssue{
				ToolName: t.Name,
				Kind:     "mismatch",
				Detail:   err.Error(),
			})
			continue
		}
		pin, exists := lf.Tools[t.Name]
		if !exists {
			issues = append(issues, VerificationIssue{
				ToolName:   t.Name,
				Kind:       "unpinned",
				ActualHash: actual,
				Detail:     fmt.Sprintf("tool %q is not present in lockfile", t.Name),
			})
			continue
		}
		if pin.SHA256 != actual {
			issues = append(issues, VerificationIssue{
				ToolName:     t.Name,
				Kind:         "mismatch",
				ExpectedHash: pin.SHA256,
				ActualHash:   actual,
				Detail:       fmt.Sprintf("tool %q schema/description changed (possible rug-pull attack)", t.Name),
			})
		}
	}
	return issues
}
