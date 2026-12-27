package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	headerVersion = "Mcp-Protocol-Version"
	headerSession = "Mcp-Session-Id"
	headerMethod  = "Mcp-Method"
	headerName    = "Mcp-Name"

	// httpCallTimeout bounds one call, including the time a response stream stays open.
	httpCallTimeout = 5 * time.Minute
)

var defaultHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{Transport: transport}
}()

// errSessionExpired means a legacy server no longer knows the session and did not run the request.
var errSessionExpired = errors.New("the upstream session has expired")

// httpStatusError is an HTTP failure without a usable JSON-RPC body. The body is not included,
// because error text reaches the model and this text was not inspected.
type httpStatusError struct{ status int }

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("upstream answered with HTTP status %d", e.status)
}

// notMCP reports whether the status can come from a server that does not know the request. Login
// and rate-limit failures say nothing about the protocol version.
func (e *httpStatusError) notMCP() bool {
	switch e.status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return false
	}
	return e.status >= 400 && e.status < 500
}

// HTTPUpstream forwards MCP JSON-RPC calls over Streamable HTTP. It supports both the stateless
// revision, which mirrors parts of a request in headers, and earlier ones with sessions.
type HTTPUpstream struct {
	URL    string
	Client *http.Client

	nextID atomic.Int64

	mu      sync.Mutex
	session string
	version string                 // negotiated with a legacy server
	tools   map[string]toolHeaders // learned from tools/list of a modern server
}

// Call sends one request and waits for its response.
func (h *HTTPUpstream) Call(ctx context.Context, msg Message) (Message, error) {
	_, modern := requestVersion(msg.Params)
	switch {
	case modern && msg.Method == "tools/list":
		resp, err := h.roundTrip(ctx, msg, nil)
		if err == nil && resp.Error == nil {
			resp = h.learnTools(resp)
		}
		return resp, err
	case modern && msg.Method == "tools/call":
		return h.callTool(ctx, msg)
	case msg.Method == "initialize":
		h.mu.Lock()
		h.session, h.version = "", ""
		h.mu.Unlock()
		resp, err := h.roundTrip(ctx, msg, nil)
		if err == nil && resp.Error == nil {
			result, _ := parseObject(resp.Result)
			h.mu.Lock()
			h.version = result.text("protocolVersion")
			h.mu.Unlock()
		}
		return resp, err
	}
	return h.roundTrip(ctx, msg, nil)
}

// callTool adds the headers that the tool definition asks for.
func (h *HTTPUpstream) callTool(ctx context.Context, msg Message) (Message, error) {
	params, _ := parseObject(msg.Params)
	name := params.text("name")
	h.mu.Lock()
	known, ok := h.tools[name]
	h.mu.Unlock()
	if !ok {
		known = h.refreshTool(ctx, params["_meta"], name)
	}
	for attempt := 0; ; attempt++ {
		extra, err := known.build(params["arguments"])
		if err != nil {
			return Message{}, fmt.Errorf("tool %q: %w", name, err)
		}
		resp, err := h.roundTrip(ctx, msg, extra)
		if err != nil || resp.Error == nil || resp.Error.Code != codeHeaderMismatch {
			return resp, err
		}
		if attempt > 0 {
			return Message{}, errors.New("upstream refused the request headers")
		}
		// The tool definition may have changed. A refused request was not run.
		known = h.refreshTool(ctx, params["_meta"], name)
	}
}

func (h *HTTPUpstream) refreshTool(ctx context.Context, meta json.RawMessage, name string) toolHeaders {
	params := object{}
	if meta != nil {
		params["_meta"] = meta
	}
	_, _ = listTools(ctx, h, params) // Call learns from every page
	h.mu.Lock()
	defer h.mu.Unlock()
	known, ok := h.tools[name]
	if !ok {
		if h.tools == nil {
			h.tools = make(map[string]toolHeaders)
		}
		h.tools[name] = known
	}
	return known
}

// Notify posts a JSON-RPC notification.
func (h *HTTPUpstream) Notify(ctx context.Context, msg Message) error {
	msg.ID = nil
	ctx, cancel := context.WithTimeout(ctx, httpCallTimeout)
	defer cancel()
	resp, err := h.post(ctx, msg, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &httpStatusError{resp.StatusCode}
	}
	return nil
}

// Close ends the session of a legacy server.
func (h *HTTPUpstream) Close() error {
	h.mu.Lock()
	session, version := h.session, h.version
	h.session = ""
	h.mu.Unlock()
	if session == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, h.URL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set(headerSession, session)
	if version != "" {
		req.Header.Set(headerVersion, version)
	}
	if resp, err := h.client().Do(req); err == nil {
		_ = resp.Body.Close()
	}
	return nil // a server may refuse to end sessions
}

func (h *HTTPUpstream) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return defaultHTTPClient
}

func (h *HTTPUpstream) post(ctx context.Context, msg Message, extra http.Header) (*http.Response, error) {
	if msg.JSONRPC == "" {
		msg.JSONRPC = "2.0"
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if version, modern := requestVersion(msg.Params); modern {
		req.Header.Set(headerVersion, version)
		req.Header.Set(headerMethod, msg.Method)
		if name, ok := headerNameValue(msg); ok {
			req.Header.Set(headerName, encodeHeaderValue(name))
		}
		for key, values := range extra {
			req.Header[key] = values
		}
	} else {
		h.mu.Lock()
		if h.version != "" {
			req.Header.Set(headerVersion, h.version)
		}
		if h.session != "" {
			req.Header.Set(headerSession, h.session)
		}
		h.mu.Unlock()
	}
	return h.client().Do(req)
}

func (h *HTTPUpstream) roundTrip(ctx context.Context, msg Message, extra http.Header) (Message, error) {
	ctx, cancel := context.WithTimeout(ctx, httpCallTimeout)
	defer cancel()

	// Requests of different clients share this connection, so their IDs could collide.
	originalID := msg.ID
	msg.ID = json.RawMessage(fmt.Sprintf(`"tg-%d"`, h.nextID.Add(1)))

	resp, err := h.post(ctx, msg, extra)
	if err != nil {
		return Message{}, err
	}
	defer resp.Body.Close()

	success := resp.StatusCode >= 200 && resp.StatusCode <= 299
	if resp.StatusCode == http.StatusNotFound && resp.Request.Header.Get(headerSession) != "" {
		return Message{}, errSessionExpired
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var out Message
	if success && mediaType == "text/event-stream" {
		out, err = readEventStream(resp.Body, msg.ID)
	} else {
		err = json.NewDecoder(io.LimitReader(resp.Body, maxMessageBytes)).Decode(&out)
	}
	if !success && (err != nil || out.Error == nil) {
		return Message{}, &httpStatusError{resp.StatusCode}
	}
	if err != nil {
		return Message{}, fmt.Errorf("decode HTTP MCP response: %w", err)
	}
	if out.Error == nil && isNull(out.Result) {
		return Message{}, errors.New("upstream response has neither a result nor an error")
	}
	if msg.Method == "initialize" && out.Error == nil {
		h.mu.Lock()
		h.session = resp.Header.Get(headerSession)
		h.mu.Unlock()
	}
	return Message{JSONRPC: "2.0", ID: originalID, Result: out.Result, Error: out.Error}, nil
}

// readEventStream returns the response with the given ID from a Server-Sent Events stream.
// Notifications and requests from the server are skipped.
func readEventStream(r io.Reader, id json.RawMessage) (Message, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxMessageBytes)
	var data []byte
	hasData := false

	event := func() (Message, bool) {
		defer func() { data, hasData = data[:0], false }()
		var msg Message
		if !hasData || json.Unmarshal(data, &msg) != nil || msg.Method != "" || !bytes.Equal(msg.ID, id) {
			return Message{}, false
		}
		return msg, true
	}
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			if msg, ok := event(); ok {
				return msg, nil
			}
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		if string(field) != "data" { // comments, event names, and IDs carry nothing toolgate needs
			continue
		}
		value = bytes.TrimPrefix(value, []byte(" "))
		if len(data)+len(value) > maxMessageBytes {
			return Message{}, errors.New("event is too large")
		}
		if hasData {
			data = append(data, '\n')
		}
		data, hasData = append(data, value...), true
	}
	if err := scanner.Err(); err != nil {
		return Message{}, err
	}
	if msg, ok := event(); ok { // the stream ended without a final blank line
		return msg, nil
	}
	return Message{}, errors.New("the event stream ended without a response")
}

// checkHTTPHeaders makes sure the headers of a modern request agree with its body, so nothing in
// front of toolgate can be shown a different request than the one that is checked and forwarded.
// It returns nil for requests of earlier revisions.
func checkHTTPHeaders(header http.Header, msg Message) *RPCError {
	version := header.Get(headerVersion)
	bodyVersion, modern := requestVersion(msg.Params)
	if !modern && (version == "" || negotiateLegacy(version) == version) {
		return nil
	}
	mismatch := func(name string) *RPCError {
		return &RPCError{Code: codeHeaderMismatch, Message: "Header mismatch: " + name + " is missing or does not match the request body"}
	}
	if version != "" && version != modernVersion && (!modern || version == bodyVersion) {
		return unsupportedVersion(version)
	}
	if !modern {
		return &RPCError{Code: codeInvalidParams, Message: "Invalid params: _meta must contain " + metaVersion}
	}
	if version != bodyVersion {
		return mismatch("MCP-Protocol-Version")
	}
	if header.Get(headerMethod) != msg.Method {
		return mismatch(headerMethod)
	}
	if name, ok := headerNameValue(msg); ok {
		if got, valid := decodeHeaderValue(header.Get(headerName)); !valid || got != name {
			return mismatch(headerName)
		}
	}
	return checkRequestMeta(msg.Params)
}

// headerNameValue returns the body value that Mcp-Name mirrors.
func headerNameValue(msg Message) (string, bool) {
	params, _ := parseObject(msg.Params)
	switch msg.Method {
	case "tools/call", "prompts/get":
		return params.text("name"), true
	case "resources/read":
		return params.text("uri"), true
	}
	return "", false
}

// httpStatus maps the protocol errors that a modern client recognizes by status code.
func httpStatus(rpcErr *RPCError) int {
	if rpcErr == nil {
		return http.StatusOK
	}
	switch rpcErr.Code {
	case codeMethodNotAllowed:
		return http.StatusNotFound
	case codeMissingClientCapability, codeUnsupportedVersion:
		return http.StatusBadRequest
	}
	return http.StatusOK
}
