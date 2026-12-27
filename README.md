# toolgate

**Zero-Trust MCP Security Firewall & Human-in-the-Loop Gateway** written in **Go** — ships as a **single static binary** with cryptographic tool schema pinning, Policy-as-Code, bidirectional DLP, indirect prompt-injection quarantine, SHA-256 hash-chained audit logs, and an embedded real-time HITL approval dashboard.

[![CI](https://github.com/muhammaddani/toolgate/actions/workflows/ci.yml/badge.svg)](https://github.com/muhammaddani/toolgate/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero CGO](https://img.shields.io/badge/Build-Single%20Static%20Binary-22c55e)](#quick-start)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/muhammaddani-toolgate-kg643c?v=680855df0ee0ae160b46fe4c88410316)](https://m8ven.ai/mcp/muhammaddani-toolgate-kg643c?s=readme)

---

## Embedded HITL Approval & Audit Dashboard

![toolgate HITL Approval Dashboard & Hash-Chained Audit Trail](docs/dashboard.png)

---

## Why `toolgate`?

AI Agents connected to databases, filesystems, and external APIs via the **Model Context Protocol (MCP)** run under implicit trust by default. `toolgate` sits between the AI Agent and upstream MCP servers as a **fail-closed security boundary**:

- **Zero Runtime Dependencies:** Single static Go binary (`CGO_ENABLED=0`) with only **3 direct third-party dependencies** (`gopkg.in/yaml.v3`, pure-Go `modernc.org/sqlite`, and the official MCP Go SDK), keeping startup latency in milliseconds and minimizing supply-chain attack surface.
- **Multi-Server MCP Aggregation & Resource Guard:** Multiplexes multiple upstream MCP servers (`stdio` and Streamable HTTP) with automatic `<server>__<tool>` namespacing and enforces Policy-as-Code + DLP + prompt-injection quarantine on both `tools/call` and `resources/read`.
- **Cryptographic Tool Pinning:** Locks every upstream tool's canonical SHA-256 hash in `toolgate.lock.json` and detects hidden prompt-injection instructions in tool descriptions (*rug-pull / tool poisoning defense*).
- **Human-in-the-Loop (HITL) Dashboard & Telegram Bot:** Suspends high-risk calls (e.g., `SQL DELETE/UPDATE`) with bounded TTLs and streams real-time approval cards via SSE to an embedded dashboard (`//go:embed`, optionally protected by constant-time Bearer `--api-token` auth) or interactive **Telegram Bot Approve/Deny buttons**.
- **Tamper-Evident Audit Ledger:** Every allow, deny, redaction, quarantine, and human decision is stored in a SHA-256 hash-chained SQLite log verifiable via `toolgate audit verify`. Changed, deleted, or reordered events are detected, including deletions at the end.

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] -->|"MCP (stdio / Streamable HTTP)"| Proxy["toolgate Proxy"]

    subgraph Pipeline["toolgate Security Pipeline (Fail-Closed)"]
        Proxy --> Pin["1. SHA-256 Tool Pinning & Poisoning Check"]
        Pin --> RL["2. Sliding-Window Rate Limiter"]
        RL --> DLPIn["3. Request DLP Scanner"]
        DLPIn --> Policy["4. YAML Policy-as-Code Engine"]
        Policy --> HITL{"Action?"}
    end

    HITL -->|"Allow"| Upstream["Upstream MCP Server"]
    HITL -->|"Deny"| Block["JSON-RPC Security Error"]
    HITL -->|"Require Approval"| Queue["HITL Queue (TTL) + Embedded Web UI"]
    Queue -->|"Approved"| Upstream
    Queue -->|"Denied / Expired"| Block

    Upstream --> Out["5. Response DLP Redaction & Indirect Injection Quarantine"]
    Out --> Agent

    Policy -.-> Audit["SHA-256 Hash-Chained SQLite Audit Log"]
    Queue -.-> Audit
    Out -.-> Audit
```

---

## Threat Model Coverage

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat matrix.

| ID | Threat | Mitigation in `toolgate` |
|---|---|---|
| **T1** | Tool Poisoning & Rug-Pull | Canonical SHA-256 pinning (`toolgate.lock.json`) + description poisoning heuristics |
| **T2** | Destructive / Unauthorized Execution | Fail-closed YAML Policy-as-Code (`allow` / `deny` / `require_approval`, default `deny`) |
| **T3** | Secret & PII Exfiltration | Bidirectional DLP (AWS/GitHub/API keys, JWTs, DB URIs, private keys, NIK/SSN + Shannon entropy) |
| **T4** | Indirect Prompt Injection via Tool Output | Response Inspector quarantines or taint-tags injected instructions & markdown tracking images |
| **T5** | Runaway Agent / Cost DoS | Per-agent, per-tool sliding-window rate limiter |
| **T6** | Audit Log Tampering | Append-only SHA-256 hash chain + `toolgate audit verify` |

---

## Quick Start

### 1. Build Static Binaries

```bash
go build -o toolgate ./cmd/toolgate
go build -o vulnerable-mcp-server ./examples/vulnerable-mcp-server
```

### 2. Pin Trusted Upstream Tool Definitions

```bash
./toolgate pin --lock toolgate.lock.json -- ./vulnerable-mcp-server
```

Try pinning a compromised server with `-rug-pull` — `toolgate` refuses immediately:

```bash
./toolgate pin --lock poisoned.lock.json -- ./vulnerable-mcp-server -rug-pull
# Refusing to pin: potential tool poisoning detected!
```

### 3. Dry-Run Policy Rules in CI

```bash
./toolgate policy test --policy examples/policies/default.yaml --tool db_query --args '{"sql":"SELECT id FROM users"}'
./toolgate policy test --policy examples/policies/default.yaml --tool db_query --args '{"sql":"DELETE FROM users"}'
./toolgate policy test --policy examples/policies/default.yaml --tool db_query --args '{"sql":"DROP TABLE users"}'
```

### 4. Run the Firewall + Embedded HITL Dashboard

**Stdio mode** (drop-in wrapper for Claude Desktop / Cursor / local MCP clients):

```bash
./toolgate proxy \
  --policy examples/policies/default.yaml \
  --dashboard 127.0.0.1:8787 \
  -- ./vulnerable-mcp-server
```

**Streamable HTTP mode** (exposes `POST /mcp` + Bearer-protected HITL Dashboard at `http://127.0.0.1:8787/`):

```bash
./toolgate serve \
  --policy examples/policies/default.yaml \
  --listen 127.0.0.1:8787 \
  --api-token "$TOOLGATE_API_TOKEN" \
  --mcp-token "$TOOLGATE_MCP_TOKEN" \
  -- ./vulnerable-mcp-server
```

The operator token (`--api-token`) approves calls; the agent token (`--mcp-token`) only reaches `/mcp`. They must differ, so an agent cannot approve its own calls. Both are required when listening beyond loopback, and `toolgate` refuses to start without them. For real use, set them only through the environment variables and omit the flags, since command lines are visible to other local processes.

**MCP versions and transports.** Clients and upstream servers can use different MCP revisions; toolgate translates between them:

| | Supported |
|---|---|
| MCP revisions | `2026-07-28` (stateless), and `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05` |
| Upstream servers | stdio, and Streamable HTTP with JSON or SSE responses |
| Clients | stdio, and Streamable HTTP with JSON responses |

Not relayed: progress and log notifications, `subscriptions/listen`, protocol extensions such as tasks, and requests that servers of older revisions start themselves (sampling, elicitation, roots). In `2026-07-28`, servers ask these questions through an `input_required` result, which toolgate inspects and passes on. If a held call asks such a question, its retry needs a second approval.

Requests that toolgate blocks return these JSON-RPC error codes: `-31010` pin mismatch, `-31011` audit log unavailable, `-31020` policy, `-31021` DLP, `-31022` approval denied or expired, `-31029` rate limit.

**Multi-server aggregation mode** (routes `workspace__*` and `analytics__*` + protects `resources/read` — see [examples/policies/multi-server.yaml](examples/policies/multi-server.yaml)):

```bash
./toolgate pin --policy examples/policies/multi-server.yaml --lock toolgate.lock.json
./toolgate serve --policy examples/policies/multi-server.yaml --listen 127.0.0.1:8787
```

### 5. Verify Tamper-Evident Audit Chain

```bash
./toolgate audit verify --audit toolgate-audit.db
```

The exit code is `0` for an intact log, `1` if it was tampered with, and `2` if it is missing or unreadable.

Someone who can write to the database can also rewrite all of it consistently. To detect that, save the output where the machine running toolgate cannot change it, and compare against it next time:

```bash
./toolgate audit verify > new.json                            # first run; store new.json elsewhere as saved.json
./toolgate audit verify --checkpoint saved.json > new.json    # later runs; replace saved.json if this succeeds
```

Events added since the last saved checkpoint are not covered, so save one regularly.

### 6. Inspect toolgate from an MCP Client (Read-Only)

`toolgate mcp` is a separate stdio MCP server that lets an assistant explain policy decisions and check the audit log:

```bash
./toolgate mcp --policy toolgate.yaml --audit toolgate-audit.db
```

| Tool | What it does |
|---|---|
| `policy_test` | Reports whether a call would be allowed, denied, or held for approval, without executing it |
| `policy_summary` | Lists the mode, default action, enabled guards, and rules (argument patterns are omitted) |
| `audit_verify` | Verifies the SHA-256 hash chain of the audit log |
| `audit_recent` | Lists recent decisions without call arguments or agent identities |

It cannot approve calls, run upstream tools, or write files, and it needs no credentials. `policy_test` does let a client probe the policy without leaving audit entries, so connect it only to clients you would let read the policy.

---

## Performance Benchmarks

Measured via `go test -run=^$ -bench=. -benchmem ./internal/mcp` (Intel i5-10300H, Go 1.27, `CGO_ENABLED=0`):

| Operation | Latency | Memory / op | Allocs / op |
|---|---:|---:|---:|
| Policy-as-Code Evaluation (`BenchmarkPolicyEvaluate`) | **0.86 µs** | 81 B | 4 |
| Bidirectional DLP Scan + Redact (`BenchmarkDLPScanAndRedact`) | **37.5 µs** | 34 B | 2 |
| Full Firewall Deny Path (`BenchmarkFirewallDenyPath`) | **57.9 µs** | 2.8 KB | 48 |
| Full Firewall Allow Path — Pinning + Rate Limit + Req/Res DLP + Policy + Injection Guard (`BenchmarkFirewallAllowPath`) | **94.0 µs (< 0.1 ms)** | 5.0 KB | 85 |

---

## Development & Testing

```bash
go vet ./...
go test -race -v ./...
go test -run=^$ -bench=. -benchmem ./internal/mcp
```

---

## Companion Project

Pairs with [`redprobe`](https://github.com/muhammaddani/redprobe) (**Pre-Deploy / Shift-Left AI Red-Team CI Gate**) to form a complete AI security stack: `redprobe` tests AI applications before deployment, while `toolgate` protects and audits AI agents at runtime.

## License

MIT © [Muhammad Dani Noar](https://github.com/muhammaddani)

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and for how each credential is used.

## Privacy

See [PRIVACY.md](PRIVACY.md) for the privacy policy. toolgate runs on operator controlled infrastructure and contains no maintainer telemetry.
