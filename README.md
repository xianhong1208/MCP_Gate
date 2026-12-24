# MCP Gate

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/xianhong1208/MCP_Gate/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/xianhong1208/MCP_Gate/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/xianhong1208/MCP_Gate)](https://github.com/xianhong1208/MCP_Gate/releases/latest)

**Sign-in, tokens and a console for the MCP servers you run: an open-source OAuth 2.1 authorization server built for the Model Context Protocol.**

[繁體中文](README.zh-TW.md) · [Reference](docs/reference.md) · [Deploy](docs/deploy.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)

![The MCP Gate console: a FastMCP server's page with its audience, a wired revocation feed and its two tools](docs/images/console-service.png)

MCP Gate puts standards-based authentication in front of every MCP server you run. A [FastMCP](https://gofastmcp.com) server is protected with a few lines, MCP clients such as Claude Code, Claude Desktop and Cursor connect through the OAuth flow they already implement, and scripts use personal access tokens. Your servers verify tokens offline against MCP Gate's public keys; MCP Gate is never on the request path.

## What's new

**1.3.1** (2026-11-09): signing in from the consent screen returns to the authorization request, and two services can no longer share one audience. 1.3.0 added a one-time setup token for the first owner and a dependency audit in CI. See the [changelog](CHANGELOG.md) for every release, and the [roadmap](ROADMAP.md) for what comes next.

## Key features

- **A standards-based authorization server.** Covers the authorization part of the [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) (2026-07-28): RFC 8414 metadata, Client ID Metadata Documents (the preferred registration method), RFC 7591 dynamic client registration (deprecated by the specification, still supported), authorization code + PKCE, refresh-token rotation with replay detection, RFC 7009 revocation, RFC 7662 introspection, RFC 8707 resource indicators, RFC 9207 `iss`, and `private_key_jwt` client authentication.
- **Offline verification.** RS256 tokens bound to each server's audience, so a token for one server never works on another. Servers fetch the JWKS once and verify locally. Signing keys rotate on their own every 90 days, each published a day before it signs; a leaked key can be revoked from the console, and `ENCRYPTION_KEY` rotates with one command.
- **Revocation that reaches offline verifiers.** A server polls the revocation feed and refuses a revoked token within seconds, personal access tokens included, without calling MCP Gate per request.
- **A consent screen** for clients that register themselves, with decisions remembered per client and server.
- **Connect a client in one step.** Each server's page has ready-made configuration for Claude Code, Cursor, VS Code and Codex (commands, the config file to copy or download, a one-click Cursor install link), signing in through MCP Gate by default. See [Connect a client](#6-connect-a-client).
- **Personal access tokens** for scripts, CI and machines without a browser; the client snippets read them from an environment variable, never from the file.
- **A server registry.** Register or scan MCP servers, sync their tools, watch their health, and see each tool list as a given token sees it ("Inspect as"). It speaks MCP 2026-07-28 (`server/discover`, stateless servers) and falls back to the `initialize` handshake for servers on 2024-11-05 to 2025-11-25; each server's page shows which one it answered with. See [MCP protocol versions](docs/reference.md#mcp-protocol-versions).
- **Tool pinning.** Every tool definition is pinned by a SHA-256 hash; a new or changed tool waits for an admin, who sees a diff against the approved version before approving or rejecting it. A FastMCP middleware on your server hides every unapproved tool and reports new ones at once. See [Tool pinning and approval](docs/reference.md#tool-pinning-and-approval).
- **Poisoning scan.** Built-in rules flag hidden instructions, invisible characters, mentions of other servers' tools, requests for secrets, suspicious URLs and encoded text in a tool definition, highlighted on the approval card. No model and no network; findings inform the approval and never block on their own. See [Poisoning scan](docs/reference.md#poisoning-scan).
- **Tool access rules (1.6).** Put tools in scopes (bundles), deny tools to a personal access token, client, user or group, or limit them to a set of tools; MCP Gate evaluates who may call what (deny, then "only", then scope), and the same FastMCP middleware applies the rules on your server within one poll: denied tools are hidden, a tool that needs a scope the token lacks is refused with an HTTP 403 `insufficient_scope` challenge (step-up: Claude Code asks you to sign in again for that scope and retries the call) and a message that names the scope. The consent page shows which tools each scope unlocks and marks what is new. The console has an **Access** tab per server, a **Bundles** page and a **Groups** page to set all of this up, and warns when a server's middleware is too old to enforce it. **Inspect as** a token shows which tools it may call and why not the others, and points out where the server's own list disagrees; a token's page lists the tools it can call, and a **What if** form checks a client, user or group member with extra scopes before anything is issued. See [Tool access rules](docs/reference.md#tool-access-rules).
- **Tool call reports.** A server can report its tool calls to MCP Gate: which tool, who called, how it ended and how long it took. `MCPGateToolAudit`, a FastMCP middleware, does it in the background. The console's **Tool Calls** page filters and exports them, and shows the error rate and latency of each tool. Arguments and results are not recorded. See [Tool call reports](docs/reference.md#tool-call-reports).
- **Quotas.** Limit how many calls a token, client, user, group member or any caller may make to a server's tools, per minute and per day. The server refuses calls over the limit, and the console shows today's use. See [Quotas](docs/reference.md#quotas).
- **OpenTelemetry.** Send the reported tool calls and MCP Gate's own metrics to your monitoring system over OTLP, by setting one variable. User, client and token ids only; no emails, arguments or results. See [OpenTelemetry](docs/reference.md#opentelemetry).
- **Alerts.** Built-in rules watch for servers that are down, failing tools, quotas, tools waiting for approval, replayed tokens and failed sign-ins. The console lists them, and messages go to Discord, Slack, Teams or a signed webhook. See [Alerts](docs/reference.md#alerts).
- **Marketplace and orchestrator.** Deploy MCP servers from a catalog, search the official MCP registry, or paste a `{command, args, env}` block and let MCP Gate run it in Docker or as a local process behind an HTTP bridge. An `npx` or `uvx` server keeps the version it was created with; MCP Gate looks for newer ones every day, a person applies them from the Marketplace card, and you can go back one version. Containers get memory, CPU and process limits, adjustable per server.
- **Zero-config start.** SQLite by default, secrets generated on first run, an in-browser setup for the owner account; PostgreSQL is one environment variable away. The console speaks English and Traditional Chinese.

## Installation

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/), or only Docker ([With Docker](#with-docker)). Docker is also needed for the Marketplace.

```bash
git clone https://github.com/xianhong1208/MCP_Gate.git
cd MCP_Gate
uv sync
cp .env.example .env      # optional: every setting has a working default
uv run python main.py
```

Settings are environment variables (`.env`) read by five files under `config/`: `database.yaml`, `oauth.yaml`, `identity.yaml`, `security.yaml` and `system.yaml`. Upgrading from 1.3, where it was one `config.yaml`: see [Upgrading to 1.4](docs/reference.md#upgrading-to-14).

The startup log says where everything is:

```
  Version:    1.3.1
  Address:    http://0.0.0.0:4568
  Issuer:     http://localhost:4568
  Database:   sqlite:///data/mcp_gate.db
  Metadata:   http://localhost:4568/.well-known/oauth-authorization-server
  JWKS:       http://localhost:4568/.well-known/jwks.json
  No admin account yet → open http://localhost:4568/setup to create the owner
  Setup token: 7Qw…  (also in secrets/secrets.json as SETUP_TOKEN; it stops working once the owner exists)
```

Open <http://localhost:4568/setup>, paste the **setup token** from the log and create the owner account. (Or set `ADMIN_EMAIL` and `ADMIN_PASSWORD` before the first start.)

> **Not on `localhost`?** Set `OAUTH_ISSUER` to the public URL (for example `https://mcp.example.com`) before you issue any tokens. It is written into every token, and changing it later invalidates them all. See [Deploy](docs/deploy.md).

### With Docker

The official image is [`tonyhuang1101/mcp-gate`](https://hub.docker.com/r/tonyhuang1101/mcp-gate) (amd64 and arm64, one tag per release from 1.4.0):

```bash
docker run -d --name mcp-gate -p 4568:4568 \
  -e OAUTH_ISSUER=http://localhost:4568 \
  -v mcp-gate-data:/app/data -v mcp-gate-secrets:/app/secrets \
  tonyhuang1101/mcp-gate:1.7.2
docker logs mcp-gate | grep "Setup token"
```

Or `docker compose up -d` with the repository's `docker-compose.yml` (settings in `.env`; `--profile postgres` adds PostgreSQL; uncomment `build: .` to build the checkout instead). `OAUTH_ISSUER` must be the address clients use to reach the container. The database and the generated secrets get one volume each: back them up separately. Logs go to `docker logs`; migrations run at every start. Volumes, backups, upgrades and running behind a proxy: [Deploy → Docker](docs/deploy.md#docker).

## Quick start

This walk-through protects a FastMCP server with MCP Gate, calls it with a personal access token, and turns on the revocation feed and tool approvals. It assumes MCP Gate at `http://localhost:4568` and the server at `http://127.0.0.1:8000/mcp`.

### 1. Register the server

In the console, open **Services → Register Service** and enter host `127.0.0.1`, port `8000` and path `/mcp`. The server's **audience**, the URL its tokens are valid for, defaults to its MCP URL: `http://127.0.0.1:8000/mcp`. Register first: MCP Gate only issues tokens for audiences it knows.

### 2. (Optional) Register a client for the revocation feed and tool approvals

On its own, a server that verifies offline keeps accepting a revoked token until it expires. To have it refuse revoked tokens within seconds, open **OAuth Clients → Register trusted client** and choose:

- grant type `client_credentials` only, no redirect URIs;
- authentication *Client secret*;
- **Resource server for**: the server you registered in step 1.

Copy the client id and secret; the secret is shown once. The same client also reads the server's tool approvals: with it, the server lists and runs only the tools you approved in the console. Skip this step and the example below runs without either.

### 3. Write the server

Copy [`examples/mcp_gate_hooks.py`](examples/mcp_gate_hooks.py) next to your server. It holds `MCPGateVerifier`, FastMCP's `JWTVerifier` plus the revocation feed and usage reports, and `MCPGateToolPinning`, a FastMCP middleware that hides every tool an admin has not approved, and `MCPGateToolAudit`, which reports tool calls. It needs only `fastmcp` and `httpx`. Then save this as `server.py` (it is [`examples/fastmcp_server_hooks.py`](examples/fastmcp_server_hooks.py)):

```python
"""A FastMCP server protected by MCP Gate, with the revocation feed, tool approvals, tool access rules and step-up.

Every request must carry an access token issued by MCP Gate for this server's audience. Tokens are verified
offline against MCP Gate's JWKS; MCP Gate is never on the request path. When a resource-server client is
configured (MCP_GATE_CLIENT_ID / MCP_GATE_CLIENT_SECRET):

- MCPGateVerifier polls MCP Gate's revocation feed, so a revoked token is refused within `poll_interval`
  seconds, and reports token usage to the console;
- MCPGateToolPinning lists and runs only the tools an admin approved in the console. A new or changed tool is
  hidden at once and shows up in the console as pending. The approved list is cached in MCP_GATE_POLICY_CACHE,
  so a restart while MCP Gate is down keeps it; with no list at all every tool stays hidden.
- The same middleware applies the server's tool access rules to each token: a tool denied to the caller (or
  outside its "only these tools" rule) is hidden; a tool that needs a scope the token lacks is listed, and calling
  it fails with an error naming the scope. Rules set in the console reach the server within one poll.
- MCPGateToolAudit reports every tool call (tool, caller, outcome, duration; never arguments or results) in the
  background. Set MCP_GATE_CALLS_SPOOL to a file path to keep unsent calls across a restart.
- MCPGateScopeGate turns that refusal into a real HTTP 403 `insufficient_scope` challenge (step-up), so a client
  that supports it asks the user for the scope and retries; the error text names the scope either way.

    pip install fastmcp httpx          # or: uv add fastmcp httpx
    cp examples/mcp_gate_hooks.py .    # the four MCPGate* classes: one file
    MCP_GATE_URL=http://localhost:4568 python server.py

Before starting it, register the server in the MCP Gate console (Services -> Register Service: host
127.0.0.1, port 8000, path /mcp), so its audience is http://127.0.0.1:8000/mcp. For the feeds, also register
a confidential client with grant type client_credentials and "Resource server for" set to this server, and
export its id and secret. See the README's Quick start.
"""

import os

from fastmcp import FastMCP
from fastmcp.server.auth import RemoteAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.dependencies import get_access_token
from starlette.middleware import Middleware

from mcp_gate_hooks import MCPGateScopeGate, MCPGateToolAudit, MCPGateToolPinning, MCPGateVerifier

MCP_GATE = os.environ.get("MCP_GATE_URL", "http://localhost:4568").rstrip("/")  # MCP Gate's OAUTH_ISSUER
HOST = os.environ.get("MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("MCP_PORT", "8000"))
BASE_URL = f"http://{HOST}:{PORT}"
AUDIENCE = os.environ.get("MCP_AUDIENCE", f"{BASE_URL}/mcp")  # must equal the audience shown in the console

verifier_settings = dict(
    jwks_uri=f"{MCP_GATE}/.well-known/jwks.json",
    issuer=MCP_GATE,
    audience=AUDIENCE,
    required_scopes=["mcp:tools:invoke"],
)

middleware = []
pinning = None
if os.environ.get("MCP_GATE_CLIENT_ID"):
    # Offline verification plus the revocation feed and usage reports.
    verifier = MCPGateVerifier(
        **verifier_settings,
        client_id=os.environ["MCP_GATE_CLIENT_ID"],
        client_secret=os.environ["MCP_GATE_CLIENT_SECRET"],
        poll_interval=15,   # seconds between revocation-feed polls
        flush_interval=30,  # seconds between usage reports
    )
    # Only tools approved in the console are listed and callable, and the access rules apply to each token.
    pinning = MCPGateToolPinning(
        verifier,
        cache_file=os.environ.get("MCP_GATE_POLICY_CACHE", "mcp_gate_policy.json"),  # last approvals + rules
        poll_interval=15,   # seconds between tool-policy polls
        fail_open=False,    # True: list every tool until the first list arrives (default: hide them all)
    )
    audit = MCPGateToolAudit(verifier, spool_file=os.environ.get("MCP_GATE_CALLS_SPOOL") or None)
    middleware += [audit, pinning]  # the audit first: it also records the calls the pinning middleware refuses
else:
    # Offline verification only: a revoked token keeps working until it expires, and every tool is listed.
    verifier = JWTVerifier(**verifier_settings)

auth = RemoteAuthProvider(
    token_verifier=verifier,
    authorization_servers=[MCP_GATE],  # served at /.well-known/oauth-protected-resource for OAuth clients
    base_url=BASE_URL,
)

mcp = FastMCP(name="demo", instructions="A demo server protected by MCP Gate", auth=auth, middleware=middleware)


@mcp.tool
def hello(name: str) -> str:
    """Return a greeting."""
    return f"Hello, {name}!"


@mcp.tool
def whoami() -> dict:
    """Return who the caller's access token belongs to."""
    token = get_access_token()
    return {
        "subject": token.subject if token else None,
        "client_id": token.client_id if token else None,
        "scopes": token.scopes if token else [],
    }


if __name__ == "__main__":
    feeds = "on" if isinstance(verifier, MCPGateVerifier) else "off"
    print(f"MCP Gate: {MCP_GATE}   audience: {AUDIENCE}   revocation feed: {feeds}   "
          f"tool approvals, access rules and step-up: {feeds}")
    # Serves MCP 2026-07-28 (stateless) and older clients on the same endpoint. Add stateless_http=True to keep no
    # sessions for older clients either (e.g. behind a load balancer); MCPGateVerifier and the middleware work both ways.
    # The step-up gate sits in front of FastMCP's HTTP handler (an ASGI middleware), next to the pinning middleware.
    http_middleware = [Middleware(
        MCPGateScopeGate,
        pinning=pinning,
        server=mcp,
        audit=audit,
        challenge_includes_token_scopes=False,  # True: also name the token's scopes, for clients that do not union
    )] if pinning else []
    mcp.run(transport="http", host=HOST, port=PORT, middleware=http_middleware)
```

### 4. Run it

```bash
pip install fastmcp httpx                    # or: uv add fastmcp httpx
export MCP_GATE_URL=http://localhost:4568    # MCP Gate's OAUTH_ISSUER
export MCP_GATE_CLIENT_ID=mcpc_…             # from step 2; leave both unset to run without the feed
export MCP_GATE_CLIENT_SECRET=…
python server.py
```

It prints `MCP Gate: http://localhost:4568   audience: http://127.0.0.1:8000/mcp   revocation feed: on   tool approvals, access rules and step-up: on`. Within a few seconds the server's page in the console shows **Revocation feed: Wired** and **Tool approvals: Enforced by the server**, with **Access rules enforced** under it.

With tool approvals on, a new server lists no tools until you approve them. The first time a client lists them, the server reports `hello` and `whoami` to MCP Gate, and the server's page shows them as pending, reported by the server. Read the definitions and press **Approve all**; within one poll (15 seconds in the example) both are listed. From then on, a tool whose name, description or schema changes is hidden at once and waits for your approval again, with a diff against the approved version. See [Tool approvals on the server](docs/reference.md#tool-approvals-on-the-server).

### 5. Call it with a personal access token

In the console, open **Issue Token**, choose the server, give the token a label and copy it (it is shown once). Then:

```python
import asyncio
import os

from fastmcp import Client
from fastmcp.client.auth import BearerAuth


async def main():
    pat = os.environ["MCP_GATE_PAT"]  # a personal access token issued for this server
    async with Client("http://127.0.0.1:8000/mcp", auth=BearerAuth(pat)) as client:
        print([tool.name for tool in await client.list_tools()])
        print((await client.call_tool("hello", {"name": "MCP Gate"})).data)
        print((await client.call_tool("whoami", {})).data)


asyncio.run(main())
```

```
['hello', 'whoami']
Hello, MCP Gate!
{'subject': '…', 'client_id': 'mcp-gate-console', 'scopes': ['mcp:prompts:read', 'mcp:resources:read', 'mcp:tools:invoke', 'mcp:tools:read']}
```

Without a token the server answers `401` and points the client at MCP Gate:

```bash
curl -i -X POST http://127.0.0.1:8000/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# HTTP/1.1 401 Unauthorized
# www-authenticate: Bearer scope="mcp:tools:invoke", resource_metadata="http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp"
```

Revoke the token in the console (**Tokens → Revoke**) and, with the feed on, the next call is refused within one poll interval (15 seconds in the example).

### 6. Connect a client

Open the server's page and use **Connect a client** (or the plug icon on the services list; **Connect clients** there covers every server at once). It has a tab for **Claude Code, Cursor, VS Code and Codex** with the commands, the config file to copy or download and the steps, all for that server's audience. Clients need nothing up front: on first use they find MCP Gate, identify themselves with a Client ID Metadata Document (or, older clients, register through dynamic client registration) and open the consent screen in your browser. For Claude Code:

```bash
claude mcp add --transport http demo http://127.0.0.1:8000/mcp
claude mcp login demo
```

Codex is the same with `codex mcp add demo --url http://127.0.0.1:8000/mcp` and `codex mcp login demo`; Cursor gets an **Add to Cursor** link, VS Code a `code --add-mcp` command.

On a machine without a browser (CI, a remote shell), switch the panel to **Personal token**: the snippets read a personal access token from an environment variable, never from the file:

```bash
export MCP_GATE_PAT_DEMO='<YOUR_PAT>'
claude mcp add --transport http demo http://127.0.0.1:8000/mcp \
  --header 'Authorization: Bearer ${MCP_GATE_PAT_DEMO}'
```

`GET /api/services/{id}/client-config?client=claude-code|cursor|vscode|codex` returns the same for scripts. See [Connecting MCP clients](docs/reference.md#connecting-mcp-clients) for each client's file shape and the documentation it follows. The **Integration** panel below it generates the server code.

## How it works

```
┌──────────────────────┐   ① 401 + protected-resource metadata   ┌──────────────────────┐
│      MCP client      │ ───────────────────────────────────────▶ │   your FastMCP server │
│ Claude Code / Cursor │ ◀─────────────────────────────────────── │   (resource server)   │
│  Claude Desktop / …  │   ⑤ Authorization: Bearer <JWT>          │                      │
└──────────┬───────────┘                                          └──────────┬───────────┘
           │ ② discovery + dynamic client registration                       │ ④ fetch JWKS once,
           │ ③ authorize (PKCE) → consent → code → token                     │    verify offline;
           ▼                                                                 ▼    poll revocations
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│  MCP Gate — OAuth 2.1 authorization server + console                                    │
│  /.well-known/oauth-authorization-server   /.well-known/jwks.json   /oauth/revoked       │
│  /oauth/register  /oauth/authorize  /oauth/token  /oauth/revoke  /oauth/introspect       │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

MCP Gate is the **authorization server**; your MCP servers are **resource servers** that verify tokens and never issue them. The [reference](docs/reference.md) covers each step, the token claims, every setting, Client ID Metadata Documents, the revocation feed, the console pages and the HTTP API.

## Deployment options

| Where | How |
|---|---|
| Your machine | `uv run python main.py`, SQLite in `data/`. The default issuer is `http://localhost:4568`. |
| A server, behind HTTPS | A reverse proxy (nginx or Caddy) in front, `OAUTH_ISSUER` set to the public URL, `SECURE_COOKIE=true`: see [Deploy](docs/deploy.md). |
| PostgreSQL | `uv sync --extra postgres` and `DATABASE_URL=postgresql://…`. Migrations run at every start. |
| Docker | `tonyhuang1101/mcp-gate` with `docker run` or `docker compose up -d`: an unprivileged user, the database and the secrets in two volumes; `--profile postgres` adds PostgreSQL. See [Deploy → Docker](docs/deploy.md#docker). |

## Documentation

- [Reference](docs/reference.md): how it works, configuration, revocation feed, console, API
- [Deploy behind a reverse proxy with HTTPS](docs/deploy.md), [with Docker](docs/deploy.md#docker)
- [Troubleshooting](docs/troubleshooting.md)
- [Architecture](docs/architecture.md)
- [Security policy](SECURITY.md)
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the checks CI runs, the layering rule and the release steps.

## Licence

[MIT](LICENSE)
