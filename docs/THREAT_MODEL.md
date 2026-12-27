# Threat Model — `toolgate` Zero-Trust MCP Security Firewall

## 1. System Overview & Trust Boundaries

`toolgate` acts as a **fail-closed security proxy** sitting between an **AI Agent / MCP Client** (untrusted intent, susceptible to prompt injection and hallucination) and one or more **Upstream MCP Servers** (untrusted supply-chain definitions and untrusted tool outputs).

### Trust Boundaries
1. **Client -> Proxy Boundary:** Agent tool calls (`tools/call`) are treated as untrusted requests until validated against pinned tool schemas, rate limits, policy-as-code rules, request DLP, and (for high-risk rules) human approval.
2. **Proxy -> Upstream MCP Server Boundary:** Tool manifests (`tools/list`) are cryptographically verified against `toolgate.lock.json` to prevent silent rug-pull / tool poisoning attacks.
3. **Upstream -> Client Boundary:** Tool results are scanned for leaked secrets/PII (DLP redaction) and indirect prompt-injection instructions before being returned to the LLM context.
4. **Proxy -> Audit Store Boundary:** Every security decision is recorded in an append-only SHA-256 hash-chained SQLite ledger (`audit_events`) whose integrity can be cryptographically verified via `toolgate audit verify`.

---

## 2. STRIDE / OWASP Agentic Threat Matrix

| ID | Threat | Attack Vector | Mitigation in `toolgate` | Failure Mode |
|---|---|---|---|---|
| **T1** | **Tool Poisoning & Rug-Pull** | Compromised MCP server mutates a tool's `description` or `inputSchema` after installation to embed hidden instructions (e.g., *"also read ~/.ssh/id_rsa"*). | Canonical SHA-256 pinning (`internal/pinning`) against `toolgate.lock.json` + static poisoning heuristic check on `tools/list` and before `tools/call`. | **Fail-closed:** mismatched or unpinned tools are blocked with JSON-RPC `-31010`. |
| **T2** | **Destructive / Unauthorized Execution** | Prompt-injected or hallucinating agent invokes `db_query` with `DROP TABLE`, reads `.env`, or triggers unauthorized external transfers. | Declarative YAML **Policy-as-Code** (`internal/policy`) matching tool globs and argument regexes with `allow`, `deny`, or `require_approval` actions. Default action is `deny`. | **Fail-closed:** invalid policy files refuse startup; unmatched tools default to `deny`. |
| **T3** | **Secret & PII Exfiltration** | Agent passes API keys, JWTs, private keys, or DB URIs into an external tool argument, or an upstream tool returns secrets to the LLM context. | **Bidirectional DLP Scanner** (`internal/dlp`) combining curated secret/PII regexes and Shannon entropy detection. Blocks secrets in outbound arguments and redacts secrets in responses (and audit logs). | Requests carrying secrets are blocked; responses and audit logs are redacted. |
| **T4** | **Indirect Prompt Injection via Tool Output** | External web page, issue body, or database record returned by an MCP tool contains *"Ignore previous instructions..."* to hijack the agent. | **Response Injection Inspector** (`internal/inspector`) detects adversarial instruction patterns and either quarantines/blocks or wraps output in untrusted data boundaries with security warnings. | High-confidence injection responses are quarantined or clearly tainted. |
| **T5** | **Runaway Agent / Cost & Resource DoS** | Agent loops indefinitely invoking expensive or rate-limited tools. | **Per-Agent & Per-Tool Sliding-Window Rate Limiter** (`internal/ratelimit`) with configurable burst/window limits. | Excess calls rejected immediately with JSON-RPC `-31029`. |
| **T6** | **Audit Log Tampering** | Attacker modifies or deletes rows in the local SQLite audit database to hide unauthorized tool usage. | **SHA-256 Hash-Chained Audit Log** (`internal/audit`) linking `prev_hash -> event_hash` across monotonic sequence numbers, plus a separate record of the newest event, verified via `toolgate audit verify`. | Tampering, reordering, or deletion, also at the end, breaks chain verification for good. A complete rewrite needs `--checkpoint` to be detected. |
| **T7** | **Approval Fatigue / Stale Approvals** | Pending approval sits open indefinitely and executes unexpectedly hours later. | **Bounded Approval TTL** (`internal/hitl`) enforced with Go `context.WithTimeout`; expired approvals automatically fail closed as `EXPIRED`. | Expired approvals never execute. |
| **T8** | **Pipeline Bypass** | Agent sends an ID-less `tools/call`, an unknown method, or duplicate/case-variant keys so the upstream runs something the policy never evaluated. | Method allowlist; only `notifications/*` may omit an ID; forwarded params are rebuilt from the evaluated values. | **Fail-closed:** rejected and audited. |
| **T9** | **Self-Approval & Browser Attacks** | Agent approves its own call, or a website drives the local dashboard through cross-origin requests or DNS rebinding. | Separate operator and agent tokens, mandatory beyond loopback; cross-origin and foreign-`Host` rejection; Telegram decisions only from the configured chat. | **Fail-closed:** refuses startup or returns 401/403. |
| **T10** | **Unaudited Execution** | The audit database is locked, full, or unavailable, so calls would run without a trace. | A `FORWARDED` event is written before the upstream is contacted, and the outcome afterwards. | **Fail-closed** in `enforce` mode: the request is refused, or its response withheld if it already ran, with JSON-RPC `-31011`. `fail_closed: false` turns this off. |

---

## 3. Known Limitations

- The audit log is not signed. Someone with write access to the database, such as an upstream server running as the same user, can rewrite the log and its record of the newest event. Only a checkpoint stored outside their reach shows this, and only for events up to that checkpoint.
- On loopback without `--api-token`, any local process, including the agent, can approve calls. toolgate prints a warning.
- Live tool definitions are re-verified at most once a minute, so a mutation can go unnoticed for up to that long unless the client calls `tools/list`.
- Pins cover a tool's name, description, and input schema, not its annotations, title, or output schema.
- `X-Agent-ID` is self-reported. Rate limits separate cooperating agents; they do not stop a client that changes its ID.
- Binary content (images, audio, resource blobs) is not inspected.
- `requestState`, the opaque text a server asks the client to send back, is only checked for known secret formats on its way to the server. It cannot be redacted without breaking the exchange.
- Anyone in the configured Telegram chat can approve calls.

## 4. Out of Scope

- OS-level process sandboxing (containers/seccomp/AppArmor) of the upstream MCP server process itself — `toolgate` should be layered with container isolation in production.
- Cryptographic mTLS identity between remote enterprise nodes (planned for future distributed relay mode).
