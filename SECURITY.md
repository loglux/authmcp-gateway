# Security policy

## Reporting a vulnerability

Please report security problems **privately**, not in a public issue:

**[Report a vulnerability](https://github.com/loglux/authmcp-gateway/security/advisories/new)** (Security tab → *Report a vulnerability*).

Include what you found, how to reproduce it, the version (`authmcp-gateway version` or the image tag), and, if you have one, a suggested fix. I will reply as soon as I can, usually within a few days, and we can agree on a fix and a disclosure date together. This is a one-person, volunteer project: there is no bounty, but credit in the release notes is welcome if you want it.

## Supported versions

Only the latest release gets fixes. Please check that the problem exists in the latest version before reporting.

## What the gateway is designed to do

Some behaviour is deliberate, so a report that only points at it is not a vulnerability:

- **`AUTH_REQUIRED=false`** turns authentication off. That is a development switch, not a bypass.
- **Trusted IPs** (`MCP_TRUSTED_IPS`) may call per-server endpoints (`/mcp/{server}`) without a token. They are meant for local services on a private network.
- **Static bearer tokens** (`STATIC_BEARER_TOKENS`) are accepted as-is; keep them secret and rotate them yourself.
- **Dynamic Client Registration** is off by default. When `ALLOW_DCR=true` and `DCR_REQUIRE_INITIAL_TOKEN=false`, anyone can register an OAuth client; that is what the setting means.
- **Admin users** can add any backend MCP server URL and run the security audit against any URL. They are trusted with the gateway's network position.
- An MCP backend you add is trusted to answer honestly: its tool descriptions and results reach your clients.

## What is in scope

Reports that show a way around those assumptions, or harm beyond them, are very welcome. For example:

- reaching `/mcp`, `/admin` or `/admin/api/*` **without** valid credentials, or with a token meant for something else (audience, scope, expired, revoked, another user's);
- flaws in the OAuth flow: PKCE downgrade, redirect URI validation, authorization code reuse or injection, mix-up between authorization servers, consent bypass;
- SSRF or DNS rebinding through CIMD fetching, DCR, backend URLs or the audit feature that goes beyond what an admin is meant to reach;
- one user reading or calling another user's backends, tokens or logs;
- backend tokens or secrets leaking through logs, errors, exports, the admin API or the database in a readable form;
- injection or XSS in the admin UI, the login and consent pages, or logged request data;
- vulnerabilities in dependencies that are reachable in this project.

## Handling

I will confirm the report, reproduce it, prepare a fix and release it before details are made public. If the report is valid, you will be credited in the release notes unless you prefer otherwise.
