# Changelog

## v0.6.0

This release detects audit events that were deleted from the end of the log.

### Action required

- **Verify your audit log after upgrading.** Events that were deleted from its end under an earlier version may now be reported.
- **Check scripts that run `toolgate audit verify`.** It exits with code 2 if the log does not exist. Before, it created an empty log and reported it as valid.

### Security fixes

- Deleting the newest events left a log that verified as intact. toolgate now records the newest event separately. After a deletion, new events no longer fill the gap, so it stays visible.

### Added

- `toolgate audit verify --checkpoint saved.json` compares the log with the saved output of an earlier run. This also detects a log that was rewritten completely.
- `toolgate audit verify` prints `head_seq` and `head_hash`, which name the newest event.

## v0.5.0

This release adds the stateless MCP revision `2026-07-28` and SSE responses from upstream servers.

### Action required

- **Update anything that matches on error codes.** MCP `2026-07-28` reserves the range toolgate used, and some codes would now mean something else. Pin mismatch is `-31010` (was `-32010`), audit log unavailable `-31011` (was `-32011`), policy `-31020` (was `-32020`), DLP `-31021` (was `-32021`), approval denied `-31022` (was `-32022`), and rate limit `-31029` (was `-32029`).

### Added

- MCP `2026-07-28` for clients and upstream servers. Either side can still use an earlier revision, and toolgate translates between them.
- Upstream servers over Streamable HTTP can answer with SSE, use sessions, and ask for tool arguments in `Mcp-Param-*` headers. An expired session is reopened and the refused request is sent once more.
- Questions from a server (`input_required`) are inspected like tool output. The answers are checked for secrets, and shown to reviewers and in the audit log.

### Security fixes

- Server instructions sent when a session opens were passed to the client without inspection.
- Request metadata (`_meta`) was not checked for `resources/list`, `resources/templates/list`, `prompts/list`, and `tools/list`. Only the fields MCP needs and trace context are now forwarded, and values with known secrets are removed.
- In `prompts/get` and `completion/complete`, a duplicated JSON key could hide a value from the secret scanner.

### Changed

- With several upstream servers, `tools/list` returns the tools from all pages. Only the first page was read before.
- `initialize` agrees on a protocol version with the client instead of always answering `2024-11-05` in multi-server mode.
- HTTP calls to an upstream time out after 30 seconds without response headers, or 5 minutes in total.
- An upstream HTTP error is reported by its status only, because the response body was not inspected.
- `subscriptions/listen` is refused in every mode. It never ends with a response, so forwarding it would only block.

## v0.4.0

This release closes a gap where tools could run without an audit record.

### Action required

- **Expect calls to stop when the audit log cannot be written**, for example when the disk is full. If you prefer availability over a complete log, set `fail_closed: false`. This also lets toolgate start without its pinning lockfile.
- **Update anything that counts audit events.** Each forwarded call now adds a `FORWARDED` event before its outcome.

### Security fixes

- `tools/call` and `resources/read` ran even when the audit log could not be written. They are now refused with error `-32011`. If the request already ran and only its outcome could not be recorded, the response is withheld and the error data says `"forwarded": true`. This applies in `enforce` mode unless `fail_closed: false` is set.
- Audit events could be lost while another process was using the same audit file.

### Changed

- Every forwarded `tools/call` and `resources/read` adds a `FORWARDED` audit event before it runs, followed by its outcome. A lost upstream connection is recorded as `UPSTREAM_ERROR`.
- `toolgate mcp` now sets all four MCP tool hints explicitly.
- The container image is based on Alpine 3.25.

## v0.3.0

This is a security release. Upgrade if you run v0.2.0 or earlier.

### Action required

- **Update your SQL rules.** Policies created by `toolgate init` or copied from the examples allow stacked statements such as `SELECT 1; DROP TABLE users`. Upgrading does not change your policy file. Replace the `SELECT` pattern with `'(?i)^\s*SELECT\b[^;]*;?\s*$'`.
- **Set tokens when listening beyond localhost.** `serve` now needs both `TOOLGATE_API_TOKEN` (operator) and `TOOLGATE_MCP_TOKEN` (agents), with different values. This includes the container image. `proxy` needs the operator token if its dashboard is reachable from the network.
- **Stop passing `?token=` in URLs.** Send `Authorization: Bearer <token>` instead.
- **Check for unusual MCP methods.** Methods toolgate cannot inspect are now rejected in enforce mode, including `resources/subscribe`.

### Security fixes

- `tools/call` requests without an `id` skipped every policy check.
- `resources/read` could be evaluated for one URI while the upstream server read another.
- Changed tool definitions were not detected if the client never called `tools/list`.
- Secrets and injected instructions were not caught in structured results, embedded resources, prompts, or upstream errors.
- `/mcp` had no authentication, and websites could send requests to a local toolgate.
- Telegram approvals were not checked against the configured chat.
- Built with Go 1.27.5, which fixes 4 standard library vulnerabilities that affected toolgate.

### Added

- `toolgate mcp`: a read-only MCP server with `policy_test`, `policy_summary`, `audit_verify`, and `audit_recent`.
- `SECURITY.md`, documented known limitations, and vulnerability scanning in CI.

### Known limitations

- Without `--api-token`, any process on the same machine, including the agent, can approve calls. toolgate prints a warning.
- Changed tool definitions can go unnoticed for up to a minute between checks.
