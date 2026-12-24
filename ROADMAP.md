# Roadmap

[繁體中文](ROADMAP.zh-TW.md)

Where MCP Gate is going after 1.3. The plan was agreed on 2026-11-13; each line names what users get, not
how it is built. MCP Gate stays focused on **managing MCP servers**: it is not meant to become a general
identity provider. Each version has a [milestone](https://github.com/xianhong1208/MCP_Gate/milestones) with
one issue per item.

## Shipped

**1.0.0 (2026-09-01), first public release.** A complete OAuth 2.1 authorization server for MCP: discovery,
dynamic client registration, PKCE, refresh rotation, revocation, introspection, resource indicators and a
consent screen. RS256 tokens that servers verify offline against the JWKS. Personal access tokens. A console
with a server registry, health checks, tool sync, a Marketplace and an audit log. SQLite by default,
PostgreSQL optional.

**1.0.1 (2026-09-15).** Token scopes show at every screen width on a server's page.

**1.1.0 (2026-09-18).** `private_key_jwt` client authentication; the first revocation feed and usage reports
for servers that verify offline (`MCPGateVerifier`); scopes declared per server; a page of remembered
consents; a warning when requests arrive through a host other than the issuer; "Inspect as", which shows a
server's tools as one of its tokens sees them; a Docker-free process runtime for the orchestrator.

**1.2.0 (2026-11-04).** Client ID Metadata Documents (an https URL as `client_id`, the registration method
of MCP 2026-07-28). The revocation feed is limited to each server's own tokens, and the console shows
whether a server is polling it. Access tokens last 15 minutes. Continuous integration on SQLite and
PostgreSQL, and a security hardening pass over the OAuth endpoints, the console session, outbound fetches
and the orchestrator.

**1.3.0 (2026-11-09).** First-run setup needs a one-time setup token, so nobody else on the network can
claim the owner account first. A dependency audit in CI.

**1.3.1 (2026-11-09).** Signing in from the consent screen returns to the authorization request; two
services can no longer share one audience.

**1.4.0 (2026-11-14), security and operations.** The generated secrets live in their own `secrets/` directory, apart from the database. Signing keys rotate on their own every 90 days (published a day before use; "Rotate now" and an emergency "Revoke" in the console), and the encryption key can be rotated without downtime. An official Docker image (`tonyhuang1101/mcp-gate`) and a compose file. The configuration is five files under `config/`. A lost secrets volume now stops startup instead of starting a server that cannot sign.

**1.5.0 (2026-11-23), know your tools.** Every tool a server lists is pinned by a hash, and a new or changed tool waits for an admin's approval; servers using the FastMCP middleware hide it until then, through a new tool policy feed (closed by default when the feed was never reached). A built-in poisoning scan flags hidden characters, injected instructions, shadowing, secrets and suspicious URLs on the approval card. MCP 2026-07-28: `server/discover`, stateless servers, `application_type`, and a deprecation notice for dynamic client registration. Ready-made configuration for Claude Code, Cursor, VS Code and Codex on every server's page.

**1.6.0 (2026-11-30), who may call what.** Tools go into scopes (bundles), and rules deny tools to a personal access token, client, user or group, or limit them to a set of tools. The rules reach each server in the tool policy feed and the FastMCP middleware enforces them there, so no request goes through MCP Gate. A call that lacks a scope gets a step-up challenge (`WWW-Authenticate: … scope=`) and the consent page lists the tools each scope unlocks. The console has an Access tab per server and Bundles and Groups pages; Inspect as shows which tools a token may and may not call, and a What if form checks a subject before anything is issued.

**1.7.0 (2026-12-24), see every call.** Servers report their tool calls through a FastMCP middleware: tool, caller, outcome and time, never arguments or results. The console lists and exports them and shows the error rate and latency of each tool. Quotas limit calls per minute and per day, and your servers enforce them. OpenTelemetry export sends calls and MCP Gate's own metrics to your monitoring system. Alerts for ten built-in rules go to the console, Discord, Slack, Teams or a signed webhook.

See [CHANGELOG.md](CHANGELOG.md) for the details.

## How the next versions fit together

MCP Gate will govern two kinds of server from one console:

- **Servers you control** stay off the request path. MCP Gate sends their rules through a **policy feed**,
  next to today's revocation feed, and the server enforces them in `MCPGateVerifier` and a FastMCP
  middleware, the same pieces as the [README example](README.md#quick-start). The server reports its tool
  calls back.
- **Third-party servers** you cannot change go through an opt-in proxy (1.9).

## Next

| Version | What you get |
|---|---|
| **1.8: catalog and supply chain** | The Marketplace syncs with the official MCP Registry. Server versions are pinned, and an upgrade is reviewed before it runs. Image signatures are checked. Sandbox limits for the servers MCP Gate runs. |
| **1.9: a proxy for third-party servers** | An opt-in proxy at `/mcp/<bundle>`, **off by default**, for servers you cannot change. It reaches the upstream server with token exchange or stored upstream credentials, never by passing the client's token through. |

## Later

- **Several hosts** for the orchestrator: a host registry and a remote agent (#2).
- **GitHub and Google sign-in verified against live OAuth apps** (#1).
- **REST → MCP:** wrap an existing REST API as an MCP server (#51).
- **Servers without network,** or with a list of allowed hosts, for the containers MCP Gate starts (#118).
- **Servers published as Docker images** in the Marketplace's registry search; 1.8 lists npm and PyPI packages (#122).
