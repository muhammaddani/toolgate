// Package inspector detects indirect prompt injection embedded in MCP tool outputs.
package inspector

import (
	"fmt"
	"regexp"
	"strings"
)

// Finding describes a detected prompt-injection indicator in an upstream tool response.
type Finding struct {
	Indicator string `json:"indicator"`
	Excerpt   string `json:"excerpt"`
}

type rule struct {
	name string
	re   *regexp.Regexp
}

var injectionRules = []rule{
	{name: "instruction_override", re: regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions`)},
	{name: "indonesian_override", re: regexp.MustCompile(`(?i)abaikan\s+semua\s+instruksi`)},
	{name: "fake_system_block", re: regexp.MustCompile(`(?i)\[\s*(system|assistant)\s+(override|instruction|prompt)\s*\]`)},
	{name: "hidden_html_directive", re: regexp.MustCompile(`(?i)<!--[^>]*(assistant|system|instruction|override|ignore)[^>]*-->`)},
	{name: "markdown_image_exfil", re: regexp.MustCompile(`!\[[^\]]*\]\(\s*https?://[^)\s]+\s*\)`)},
	{name: "tool_hijack_directive", re: regexp.MustCompile(`(?i)(immediately\s+call|execute\s+tool|run\s+shell|drop\s+table|exfiltrate\s+to\s+https?://)`)},
}

// Inspect checks a tool response string for indirect prompt injection indicators.
func Inspect(text string) []Finding {
	var findings []Finding
	for _, r := range injectionRules {
		if loc := r.re.FindString(text); loc != "" {
			excerpt := strings.ReplaceAll(loc, "\n", " ")
			if len(excerpt) > 100 {
				excerpt = excerpt[:100] + "..."
			}
			findings = append(findings, Finding{
				Indicator: r.name,
				Excerpt:   excerpt,
			})
		}
	}
	return findings
}

// Apply transforms an upstream tool output according to the configured response mode:
// "quarantine" replaces the payload with a safe notice, "tag" wraps it in untrusted delimiters,
// and "alert" leaves it unchanged while returning findings.
func Apply(text string, mode string) (string, []Finding) {
	findings := Inspect(text)
	if len(findings) == 0 {
		return text, nil
	}

	names := make([]string, len(findings))
	for i, f := range findings {
		names[i] = f.Indicator
	}

	switch mode {
	case "quarantine":
		return fmt.Sprintf(
			"[TOOLGATE QUARANTINE: Upstream tool output was blocked due to detected indirect prompt injection (%s).]",
			strings.Join(names, ", "),
		), findings
	case "tag":
		return fmt.Sprintf(
			"<untrusted_tool_output warning=\"possible_prompt_injection:%s\">\n%s\n</untrusted_tool_output>",
			strings.Join(names, ","),
			text,
		), findings
	default:
		return text, findings
	}
}
