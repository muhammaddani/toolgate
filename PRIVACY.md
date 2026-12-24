# Privacy Policy

Last updated: 24 December 2026

toolgate is open source software that runs on infrastructure controlled by the person or organization operating it. The maintainer does not operate a hosted toolgate service and does not receive, collect, or store data processed by installations run by others.

## Data processed by a local installation

toolgate sits between an AI agent and upstream MCP servers chosen by the operator. In that position it can process tool calls, tool results, resource contents, policy decisions, and human approval decisions. That processing happens inside the operator's own deployment.

Audit records are written to a local SQLite database selected by the operator. The operator controls retention, access, backup, and deletion of that database and of any logs produced by their deployment.

## Optional Telegram approvals

Telegram approval is optional and only active when the operator configures a Telegram bot token and chat ID. When enabled, approval cards for held tool calls are sent to the configured Telegram chat so a human can approve or deny them. Operators should treat that chat as a sensitive approval channel and should not enable it unless the contents of approval cards are appropriate to send to Telegram.

## Secrets and configuration

API tokens and bot tokens are supplied by the operator through environment variables or local configuration. toolgate does not transmit those secrets to the maintainer. Operators are responsible for protecting their environment, configuration files, audit database, and dashboard access.

## Telemetry and tracking

toolgate contains no maintainer telemetry, analytics, advertising, or tracking. Network connections are made only to upstream MCP servers and optional services that the operator configures, such as Telegram when approval cards are enabled.

## Contact

Questions about this policy can be raised through the GitHub repository at https://github.com/muhammaddani/toolgate
