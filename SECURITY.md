# Security Policy

## Supported versions

Security fixes are made on `main` and shipped in the next tagged release. Only the latest release is supported.

## Reporting a vulnerability

Please do not publish exploit details in a public issue. Use **Security → Report a vulnerability** on the GitHub repository. If that option is not available, open an issue that only asks for a private contact channel, without technical details.

Helpful details: affected version or commit, policy file (with secrets removed), the JSON-RPC messages involved, and what reached the upstream server.

Any way to reach an upstream server without a policy decision, approve a call without the operator, or alter the audit log undetected is in scope. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the trust boundaries and known limitations.

## Credentials toolgate reads

| Variable | Used for | Sent to |
|---|---|---|
| `TOOLGATE_API_TOKEN` | Checks the operator's Bearer token on the dashboard API | Nowhere; compared locally in constant time |
| `TOOLGATE_MCP_TOKEN` | Checks the agent's Bearer token on `/mcp` | Nowhere; compared locally in constant time |
| `TOOLGATE_TELEGRAM_BOT_TOKEN` | Optional Telegram approvals | `api.telegram.org` only |
| `TOOLGATE_TELEGRAM_CHAT_ID` | Chat that receives approval cards; decisions from other chats are ignored | `api.telegram.org` only |

Upstream servers started by toolgate inherit its environment, so run it with only the variables those servers may see.
