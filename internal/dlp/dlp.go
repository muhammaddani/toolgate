// Package dlp provides bidirectional secret and PII detection & redaction.
package dlp

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Match represents a single detected secret or PII finding.
type Match struct {
	Type    string `json:"type"`
	Snippet string `json:"snippet"`
}

type detector struct {
	name string
	re   *regexp.Regexp
}

var builtinDetectors = []detector{
	{name: "aws_access_key", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{name: "github_token", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
	{name: "api_secret_key", re: regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b`)},
	{name: "google_api_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	{name: "private_key_block", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{name: "jwt_token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)},
	{name: "db_connection_uri", re: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+`)},
	{name: "credit_card", re: regexp.MustCompile(`\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{3,4}\b`)},
	{name: "ssn_or_nik", re: regexp.MustCompile(`\b(?:\d{3}-\d{2}-\d{4}|(?:1[1-9]|21|3[1-6]|5[1-3]|6[1-5]|7[1-6]|8[12]|9[124])\d{14})\b`)},
}

var entropyTokenRe = regexp.MustCompile(`\b[A-Za-z0-9_\-]{24,}\b`)

// Scanner detects and redacts secrets/PII in strings and nested tool argument maps.
type Scanner struct {
	checkEntropy     bool
	entropyThreshold float64
}

// NewScanner constructs a DLP Scanner.
func NewScanner(checkEntropy bool, entropyThreshold float64) *Scanner {
	if entropyThreshold <= 0 {
		entropyThreshold = 4.5
	}
	return &Scanner{
		checkEntropy:     checkEntropy,
		entropyThreshold: entropyThreshold,
	}
}

// ShannonEntropy calculates bits of entropy per byte for a token.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	for _, c := range counts {
		p := float64(c) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// Scan inspects text and returns all detected secret/PII matches.
func (s *Scanner) Scan(text string) []Match {
	var matches []Match
	seen := make(map[string]struct{})

	for _, det := range builtinDetectors {
		found := det.re.FindAllString(text, -1)
		for _, tok := range found {
			key := det.name + ":" + tok
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			matches = append(matches, Match{
				Type:    det.name,
				Snippet: maskPreview(tok),
			})
		}
	}

	if s.checkEntropy {
		for _, tok := range entropyTokenRe.FindAllString(text, -1) {
			if hasMixedAlphaNum(tok) && ShannonEntropy(tok) >= s.entropyThreshold {
				alreadyCovered := false
				for k := range seen {
					if strings.Contains(k, tok) {
						alreadyCovered = true
						break
					}
				}
				if !alreadyCovered {
					seen["entropy:"+tok] = struct{}{}
					matches = append(matches, Match{
						Type:    "high_entropy_secret",
						Snippet: maskPreview(tok),
					})
				}
			}
		}
	}

	return matches
}

// Redact replaces all detected secrets/PII in text with [REDACTED:<type>].
func (s *Scanner) Redact(text string) (string, []Match) {
	matches := s.Scan(text)
	if len(matches) == 0 {
		return text, nil
	}

	out := text
	for _, det := range builtinDetectors {
		replacement := fmt.Sprintf("[REDACTED:%s]", det.name)
		out = det.re.ReplaceAllString(out, replacement)
	}

	if s.checkEntropy {
		out = entropyTokenRe.ReplaceAllStringFunc(out, func(tok string) string {
			if strings.HasPrefix(tok, "REDACTED") {
				return tok
			}
			if hasMixedAlphaNum(tok) && ShannonEntropy(tok) >= s.entropyThreshold {
				return "[REDACTED:high_entropy_secret]"
			}
			return tok
		})
	}
	return out, matches
}

// ScanAndRedactValue recursively scans and redacts arbitrary JSON argument maps/slices/strings.
func (s *Scanner) ScanAndRedactValue(v any) (any, []Match) {
	switch val := v.(type) {
	case string:
		return s.Redact(val)
	case []any:
		out := make([]any, len(val))
		var all []Match
		for i, item := range val {
			red, m := s.ScanAndRedactValue(item)
			out[i] = red
			all = append(all, m...)
		}
		return out, all
	case map[string]any:
		out := make(map[string]any, len(val))
		var all []Match
		for k, item := range val {
			red, m := s.ScanAndRedactValue(item)
			out[k] = red
			all = append(all, m...)
		}
		return out, all
	default:
		return v, nil
	}
}

func hasMixedAlphaNum(s string) bool {
	var hasLetter, hasDigit bool
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		} else if r >= '0' && r <= '9' {
			hasDigit = true
		}
	}
	return hasLetter && hasDigit
}

func maskPreview(s string) string {
	if len(s) <= 10 {
		return "***"
	}
	return s[:6] + "..." + s[len(s)-4:]
}
