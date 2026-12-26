# Changelog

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
