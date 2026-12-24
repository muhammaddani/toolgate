# Changelog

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
