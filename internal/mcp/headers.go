package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	paramHeaderPrefix = "Mcp-Param-"
	schemaHeaderKey   = "x-mcp-header"
	maxSafeInteger    = 1<<53 - 1

	base64Open  = "=?base64?"
	base64Close = "?="
)

// toolHeaders lists the arguments of a tool that must be repeated in HTTP headers.
type toolHeaders struct {
	bindings []headerBinding
	invalid  error
}

type headerBinding struct {
	path []string
	name string
}

// learnTools remembers the header annotations of a tools/list page and, as the specification
// requires, removes tools whose annotations are invalid.
func (h *HTTPUpstream) learnTools(resp Message) Message {
	result, ok := parseObject(resp.Result)
	if !ok {
		return resp
	}
	var tools []json.RawMessage
	if json.Unmarshal(result["tools"], &tools) != nil {
		return resp // reported by the caller, which parses the list itself
	}
	kept := make([]json.RawMessage, 0, len(tools))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.tools == nil {
		h.tools = make(map[string]toolHeaders)
	}
	for _, raw := range tools {
		var tool struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
		}
		if json.Unmarshal(raw, &tool) != nil {
			kept = append(kept, raw)
			continue
		}
		headers := readToolHeaders(tool.InputSchema)
		h.tools[tool.Name] = headers
		if headers.invalid != nil {
			fmt.Fprintf(os.Stderr, "toolgate: ignoring tool %q: %v\n", tool.Name, headers.invalid)
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) != len(tools) {
		result["tools"], _ = json.Marshal(kept)
		resp.Result = result.raw()
	}
	return resp
}

func readToolHeaders(schema map[string]any) toolHeaders {
	var out toolHeaders
	seen := map[string]bool{}
	out.invalid = walkSchema(schema, nil, true, func(name string, path []string) error {
		if key := strings.ToLower(name); seen[key] {
			return fmt.Errorf("%s %q is used twice", schemaHeaderKey, name)
		} else {
			seen[key] = true
		}
		out.bindings = append(out.bindings, headerBinding{path: slices.Clone(path), name: name})
		return nil
	})
	return out
}

// walkSchema visits every annotation. reachable is true while the path from the root consists of
// "properties" steps only; an annotation anywhere else has no single argument to read.
func walkSchema(schema map[string]any, path []string, reachable bool, found func(string, []string) error) error {
	if annotation, ok := schema[schemaHeaderKey]; ok {
		name, isString := annotation.(string)
		if !isString || !isHeaderToken(name) {
			return errors.New(schemaHeaderKey + " is not a valid header name")
		}
		if !reachable || len(path) == 0 {
			return fmt.Errorf("%s %q is not on a plain property", schemaHeaderKey, name)
		}
		if kind, _ := schema["type"].(string); kind != "string" && kind != "integer" && kind != "boolean" {
			return fmt.Errorf("%s %q is not on a string, integer, or boolean", schemaHeaderKey, name)
		}
		if err := found(name, path); err != nil {
			return err
		}
	}
	for _, key := range sortedKeys(schema) {
		switch key {
		case schemaHeaderKey, "const", "default", "enum", "examples":
			continue // plain values, not schemas
		case "properties":
			props, _ := schema[key].(map[string]any)
			for _, name := range sortedKeys(props) {
				if sub, ok := props[name].(map[string]any); ok {
					if err := walkSchema(sub, append(path, name), reachable, found); err != nil {
						return err
					}
				}
			}
		case "$defs", "definitions", "patternProperties", "dependentSchemas":
			group, _ := schema[key].(map[string]any)
			for _, name := range sortedKeys(group) {
				if sub, ok := group[name].(map[string]any); ok {
					if err := walkSchema(sub, nil, false, found); err != nil {
						return err
					}
				}
			}
		default:
			subs, isList := schema[key].([]any)
			if !isList {
				subs = []any{schema[key]}
			}
			for _, item := range subs {
				if sub, ok := item.(map[string]any); ok {
					if err := walkSchema(sub, nil, false, found); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// build reads the annotated arguments of one call.
func (t toolHeaders) build(arguments json.RawMessage) (http.Header, error) {
	if t.invalid != nil {
		return nil, t.invalid
	}
	if len(t.bindings) == 0 {
		return nil, nil
	}
	args, err := decodeJSON(arguments)
	if err != nil {
		return nil, nil
	}
	out := http.Header{}
	for _, binding := range t.bindings {
		value := args
		for _, step := range binding.path {
			parent, _ := value.(map[string]any)
			value = parent[step]
		}
		var text string
		switch v := value.(type) {
		case string:
			text = v
		case bool:
			text = strconv.FormatBool(v)
		case json.Number:
			n, err := integerValue(v)
			if err != nil {
				return nil, fmt.Errorf("argument %q: %w", strings.Join(binding.path, "."), err)
			}
			text = strconv.FormatInt(n, 10)
		default: // absent, null, or a type the server will refuse
			continue
		}
		out.Set(paramHeaderPrefix+binding.name, encodeHeaderValue(text))
	}
	return out, nil
}

func integerValue(number json.Number) (int64, error) {
	n, err := number.Int64()
	if err != nil {
		f, floatErr := number.Float64()
		if floatErr != nil || f != float64(int64(f)) {
			return 0, errors.New("must be an integer")
		}
		n = int64(f)
	}
	if n > maxSafeInteger || n < -maxSafeInteger {
		return 0, errors.New("is too large for a header")
	}
	return n, nil
}

func isHeaderToken(s string) bool {
	for _, c := range []byte(s) {
		alphanumeric := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alphanumeric && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return s != ""
}

func plainHeaderValue(s string) bool {
	for _, c := range []byte(s) {
		if (c < 0x20 || c > 0x7E) && c != '\t' {
			return false
		}
	}
	return s == strings.Trim(s, " \t")
}

func isEncoded(s string) bool {
	return len(s) >= len(base64Open)+len(base64Close) && strings.HasPrefix(s, base64Open) && strings.HasSuffix(s, base64Close)
}

func encodeHeaderValue(s string) string {
	if plainHeaderValue(s) && !isEncoded(s) {
		return s
	}
	return base64Open + base64.StdEncoding.EncodeToString([]byte(s)) + base64Close
}

func decodeHeaderValue(s string) (string, bool) {
	if !isEncoded(s) {
		return s, plainHeaderValue(s)
	}
	b, err := base64.StdEncoding.DecodeString(s[len(base64Open) : len(s)-len(base64Close)])
	return string(b), err == nil
}
