# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.6.2] - 2026-12-14

### Changed

- Internal cleanup: about 840 fewer lines of code with the same features. Each of
  these is now written once instead of several times: access tokens for the admin
  panel and users, the account page, the token endpoints, MCP request handling,
  server health checks and token renewal, the security audit, client
  registration, the admin API and the password policy.

### Fixed

- The MCP activity log records every method's failures the same way; before, a
  refused tool call or a failing template list left no entry.

## [1.6.1] - 2026-12-14

### Security

- The account page sign-in (`/api/login`) now limits attempts like the other
  sign-ins; before, a password could be guessed without any limit.
- Attempt limits could be walked around by sending an invented address in
  `X-Forwarded-For`: the gateway believed the first entry. Forwarding headers now
  count only from a reverse proxy, and the entry the proxy added is used.
  `TRUSTED_PROXIES` names the proxies; by default any on the local network.
- The admin sign-in checks the password before saying that an account is not a
  superuser, so it no longer reveals which user names exist.

### Added

- Settings show which address the gateway sees for you, how to set up a reverse
  proxy, and an nginx example (also in the README).

### Changed

- All five places that take a password, and both client registrations, limit
  attempts, check passwords and write the audit record through `auth/signin.py`.

### Fixed

- Button labels no longer wrap ("Rotate Token" stood taller than "Delete"), and the
  registered clients table shows times to the minute.

## [1.6.0] - 2026-12-14

### Added
- The OAuth Clients page has a tab of active sign-ins (user, client, address,
  when) and can revoke one. Both tabs are paged. Revoking stops renewal and
  blocks the access tokens issued in that sign-in at once. Sign-ins made before
  this release can be revoked too, but their current access token works until it
  expires.

### Changed

- One look across the admin panel, the user portal and the sign-in pages: buttons,
  cards, fields, tables, badges and dialogs are defined once in `static/input.css`
  (dialogs and the MCP server form as shared template macros) instead of being
  copied into each page. The add and edit server dialogs share one form.

### Fixed

- After an upgrade a browser could draw the new pages with the previous version's
  cached stylesheet for up to a day, leaving them unstyled. Stylesheet and script
  addresses now carry a hash of their content.
- Deactivating a user on the Users page did nothing: the button always offered to
  activate, because the account flags arrived as `1`/`0` rather than booleans.


## [1.5.4] - 2026-12-14

### Security
- Fetching a client's metadata document could be steered inside the network:
  shared address space (`100.64.0.0/10`, used by Tailscale) passed the check,
  and the name was resolved again for the connection. Now only public addresses
  are accepted and the connection goes to the address that was checked.
- The document is read up to 64 KB (before: 1 MB, checked after downloading),
  and a `client_id` with `.` or `..` path segments is refused.

## [1.5.3] - 2026-12-14

### Changed
- A user without permission for a server gets HTTP 403 at `/mcp/{server}`
  (before: 200 with a JSON-RPC error or an empty list). `/mcp` still lists only
  what the user may use.

## [1.5.2] - 2026-12-14

### Security
- A token issued for one MCP address is good only there: one for
  `/mcp/{server}` no longer opens other servers or `/mcp`. A token for the
  gateway as a whole (the public URL, which is what earlier tokens carry) works
  everywhere, so existing sign-ins are unaffected; sign in again to get a
  narrower one.
- A token issued to an OAuth client no longer opens the admin API, even when an
  administrator signed in. Tokens from the admin panel work as before.

## [1.5.1] - 2026-12-14

### Security
- A redirect URI must be `https`, or `http` on localhost, as the MCP
  authorization spec says. App-specific schemes such as `cursor://` are no
  longer accepted at registration or from a client metadata document. Apps that
  return on `http://localhost` work, with any port. A client already registered
  with such an address keeps working; the gateway logs a warning.

## [1.5.0] - 2026-12-14

### Security
- Each OAuth refresh now returns a new refresh token and spends the old one
  (OAuth 2.1, MCP authorization). The old one is still taken for 60 seconds, for
  clients that refresh twice at once; using it later ends the whole sign-in.
- A refresh token is good only for the client it was issued to, and a
  confidential client must authenticate. Tokens issued before this release are
  bound to the client that first uses them.
- A refresh keeps the audience of the sign-in.
- `/auth/refresh` no longer accepts tokens issued to OAuth clients; they renew at
  `/oauth/token`. Logout revokes every token that came from the same sign-in.

A client that keeps using one stored refresh token has to save the new one from
each response. `scripts/codex_refresh_mcp.py` already does.

## [1.4.0] - 2026-12-14

### Added
- The gateway renews a backend's access token with a refresh token. The server
  form has a "Token renewal" section (refresh token, token endpoint, client ID
  and secret); the token is fetched on save, before it expires and after a 401.
  The request sends `resource` (RFC 8707) and authenticates the client.

  The code for renewing existed, but nothing could store a refresh token, so it
  never ran. That also means the address fix in 1.3.1 concerned only databases
  edited by hand.

### Security
- The server list sent to the admin page no longer contains backend tokens.
- The start of a renewed access token is no longer written to the debug log, and
  stored secrets are masked in the "Updated MCP server" log line.

## [1.3.4] - 2026-12-14

### Changed
- `/authorize` sends an error back to the client (`error`, `state`, `iss`) once
  the client and its redirect URI are known, instead of showing an error page.
- `/oauth/token` answers a bad grant with 400 `invalid_grant` (was 401 or 403),
  and a failed Basic client authentication names the scheme.
- Registration errors carry `error` and `error_description` (RFC 7591);
  `detail` and `error_code` are still there.
- A refused token gets `error="invalid_token"`, and the challenge asks for the
  scopes the server is configured with.

## [1.3.3] - 2026-12-14

### Security
- The consent page shows the address the user will be sent to after signing
  in, and warns when it is on their own computer.
- HTML pages can no longer be framed (`X-Frame-Options`, `frame-ancestors`).
  A panel that shows the gateway's pages inside its own stops working.
- Responses that carry tokens, codes or client secrets are sent with
  `Cache-Control: no-store`.

### Fixed
- A loopback redirect URI is accepted with any port, as OAuth 2.1 requires for
  native apps.
- A query already in the redirect URI is kept when the code is appended.

## [1.3.2] - 2026-12-13

### Security
- A disabled or deleted user's access token stops working at once: on the MCP
  endpoints, in the admin panel and in the account portal. Before, it worked
  until it expired. The admin panel also no longer trusts the token's own
  superuser claim, so a demoted admin loses access too. A disabled user can no
  longer sign in to the account portal.

## [1.3.1] - 2026-12-13

### Security
- The address for refreshing a backend's token was built by stripping any
  trailing `/`, `m`, `c` and `p` characters from the server URL:
  `https://example.com/mcp` became `https://example.co`, and the refresh token
  was sent there. Only the `/mcp` suffix is removed now. If a backend with a
  refresh token has a host ending in one of those letters (such as `.com` or
  `.app`) and `/mcp` in its URL, or nothing after the host, rotate that token.

## [1.3.0] - 2026-12-13

The move to MCP 2026-07-28 is complete and verified on a live installation. No
code changes since 1.2.99; this entry sums up what 1.2.90 to 1.2.99 brought.

- MCP 2026-07-28 for clients and backends, older revisions served as before.
  It stays off by default: set `MCP_2026_07_28=true` to turn it on.
- Access tokens are bound to this gateway: tokens without an audience, or with
  another one, are rejected. Each MCP address is described as its own resource.
- Every address requires sign-in from the first message.
- Progress and log messages of a long call reach the client.
- The admin shows which MCP revision each server and client speaks.

## [1.2.99] - 2026-12-13

### Changed
- Protected resource metadata names the address the client uses (RFC 9728):
  `.../mcp` and `.../mcp/{server}` each have their own document, and a 401
  points to it. The root document still names the public URL. Tokens keep the
  same audience, so existing sign-ins stay valid.

## [1.2.98] - 2026-12-13

### Security
- The MCP endpoints reject an access token without an audience (`aud`), as the
  MCP authorization spec requires. Tokens issued since 1.2.90 carry it. A token
  issued earlier now gets 401: OAuth clients can refresh it, a token pasted
  into a client by hand has to be issued again.

## [1.2.97] - 2026-12-13

### Added
- The admin shows which MCP revision is spoken: a line on each server card,
  next to the client on the MCP Activity page, and the last revision of each
  client on the OAuth Clients page. The request log records it too.

### Changed
- Backends that use the `initialize` handshake are offered 2025-11-25 (was
  2025-03-26). Those that agree to 2025-06-18 or later get the
  `MCP-Protocol-Version` header on the requests that follow, as the spec
  requires.

## [1.2.96] - 2026-12-13

MCP 2026-07-28 support, switched off by default: with the switch off, clients
and backends are spoken to as in 1.2.95.

### Added
- MCP 2026-07-28 for clients, off by default (`MCP_2026_07_28=true`, or
  `system.mcp_2026_enabled` in auth_settings.json): `server/discover`,
  stateless requests with `_meta`, header checks and the revision's error
  codes, `resultType`, caching hints, and cancellation by closing the
  connection. Older revisions are served as before on the same endpoint.
- Progress and log notifications (relayed since 1.2.94) reach modern clients
  too.
- With the same switch, backends that speak 2026-07-28 are spoken to that way
  (found by `server/discover`, shown on the MCP Servers page). Their questions
  to the user (`input_required`) reach modern clients and the answers go back;
  the gateway seals `requestState` to the user and the request. Older clients
  cannot be asked and get an error instead.
- `x-mcp-header`: annotated tool arguments are sent to backends as
  `Mcp-Param-*` headers and checked on requests from modern clients.

## [1.2.95] - 2026-12-13

### Security
- Per-server endpoints (`/mcp/<server>`) require authentication from the first
  message, like `/mcp`. They used to answer `initialize` to anyone, which told
  an anonymous caller which server names exist, and made clients that decide
  from that answer whether to sign in (claude.ai) fail to connect. Clients that
  send their token on `initialize`, or come from a trusted IP, see no change.
  Discovery documents (`.well-known`) stay open.

## [1.2.94] - 2026-12-13

### Fixed
- Progress and log notifications that a backend sends during a call were
  dropped: the gateway waited for the whole answer and passed on only the
  result. They now reach the client as they happen, as an event stream. A call
  with nothing to report is answered with plain JSON as before.

## [1.2.93] - 2026-12-13

### Changed
- The `MCP-PROTO` log line also names the client (`clientInfo`) and what it
  says it can do (`capabilities`, for example `elicitation.form`). Logging
  only: nothing sent to clients changes.

## [1.2.92] - 2026-12-13

### Fixed
- OAuth login failed for clients that check the authorization server's issuer
  strictly, including the official MCP Python SDK 2.x ("issuer mismatch"):
  the protected resource metadata listed the authorization server as
  `<public URL>/` while its metadata names itself `<public URL>`. The two are
  now identical (RFC 8414 section 3.3). Existing tokens are unaffected; a
  client may ask you to sign in once more.

## [1.2.91] - 2026-12-13

### Added
- `notifications/cancelled` now stops the call it names: the gateway drops its
  wait, tells the backend (with the request id the backend knows) and sends no
  JSON-RPC response for the cancelled request. Before, the notification was
  accepted and ignored, and the backend kept working.
  Covers `tools/call`, `resources/read`, `prompts/get` and
  `completion/complete`. Clients get no session from the gateway, so a
  cancellation applies to the sender's own request (matched by credential and
  request id) and does nothing when that is ambiguous.

## [1.2.90] - 2026-12-12

### Changed
- Every access token the gateway issues (password login, refresh, user portal,
  admin, OAuth grants without a `resource`) now carries `aud` set to
  `MCP_PUBLIC_URL`. Before, only tokens from a flow that sent `resource` did.
- Accepted tokens that still have no `aud` are logged as
  `MCP-TOKEN no-audience`. They stay valid for now; a later release can require
  the audience once these stop appearing.
- **Upgrade note:** a service that verifies gateway tokens itself must now
  expect (or ignore) the `aud` claim.

## [1.2.89] - 2026-12-12

### Fixed
- Resources and prompts of backends that use sessions disappeared from the
  gateway after a restart. The health checker opened the backend session
  first; the proxy then reused it without ever seeing the `initialize` reply
  and assumed the backend had tools only. The health checker now records the
  advertised capabilities along with the session. Found by the official MCP
  conformance suite.

## [1.2.88] - 2026-12-12

### Changed
- `GET /mcp` and `GET /mcp/{server}` now answer 405, as Streamable HTTP
  prescribes for a server that sends no server-initiated messages. Before, an
  authenticated GET opened a stream announcing an `endpoint` event in the
  2024-11-05 format, pointing at an address the gateway did not serve as such.
  An unauthenticated GET still answers 401 and starts OAuth.

### Removed
- The leftover HTTP+SSE transport (2024-11-05): `POST /mcp/messages`,
  `POST /mcp/{server}/messages` and `mcp/sse_handler.py`. Clients use
  `POST /mcp` (Streamable HTTP).

## [1.2.87] - 2026-12-12

### Security
- `Origin` is now validated on the MCP endpoints even when `ALLOWED_ORIGINS`
  is not set, as Streamable HTTP requires (DNS rebinding protection). The
  default accepts the origin of `MCP_PUBLIC_URL` and loopback pages; any other
  origin gets 403. Requests without `Origin` (claude.ai, CLI tools, SDKs) are
  not affected, and a configured `ALLOWED_ORIGINS` behaves exactly as before.
- **Upgrade note:** if `ALLOWED_ORIGINS` is unset and a web page on some other
  origin calls `/mcp`, add that origin to `ALLOWED_ORIGINS`.

### Changed
- A startup warning explains the default when `ALLOWED_ORIGINS` is unset, and
  the 403 (response and log line) says how to allow an origin.
- `.env.example` no longer sets a placeholder `ALLOWED_ORIGINS`; README has a
  new "Allowed Browser Origins" section.

## [1.2.86] - 2026-12-12

### Added
- A `MCP-PROTO-REPLY` log line next to the request-side `MCP-PROTO` one:
  `method=initialize offered=... answered=...` for every handshake, and
  `header=... answered=400 supported=[...]` when an unknown
  `MCP-Protocol-Version` header is rejected. Observation only; responses are
  unchanged.

## [1.2.85] - 2026-12-12

### Fixed
- `initialize` with a protocol version the gateway does not serve (for
  example 2024-11-05 or 2026-07-28) is now answered with the newest revision
  it does serve, 2025-11-25, as the spec asks, instead of the oldest
  (2025-03-26). A client offering a served version still gets exactly that
  version back.
- The 400 for an unknown `MCP-Protocol-Version` header now lists
  `data.supported` as the revisions the gateway actually answers with
  (2025-03-26, 2025-06-18, 2025-11-25). It previously also listed 2024-11-05.

## [1.2.84] - 2026-12-12

### Changed
- `initialize` now negotiates the protocol version instead of always
  answering 2025-03-26. A client that offers 2025-03-26, 2025-06-18 or
  2025-11-25 is answered with that same version, as the lifecycle spec says.
  Any other offer (2024-11-05, an unknown or missing version) is still
  answered with 2025-03-26, so a client that works today is unaffected.
  Checked on a real claude.ai connector before release: it offers
  2025-11-25, is answered 2025-11-25, and every later request (which carries
  `MCP-Protocol-Version: 2025-11-25`) is served normally.

### Added
- Contract test that the official SDK client negotiates 2025-11-25 and keeps
  working with the gateway afterwards.

## [1.2.83] - 2026-12-12

### Fixed
- Streamable HTTP requires `202 Accepted` with no body for a notification or
  a response the server accepts (2025-03-26 to 2025-11-25). The gateway
  answered `204 No Content`. It now answers 202. A JSON-RPC response sent by
  the client (an answer to a server request, which the gateway never sends)
  used to be treated as an unknown method (`Method not found: None`); it is
  now accepted with 202 as well.
- `MCP-Protocol-Version` is validated, as required since 2025-06-18: a value
  that is not a known MCP revision gets `400` with a JSON-RPC error that
  lists the supported versions. A missing header is still served normally,
  as the spec says to assume 2025-03-26. `2026-07-28` is accepted on purpose
  and answered like any unknown method, so a 2026-07-28 client keeps falling
  back to `initialize` instead of being told the version is unsupported.

### Not changed
- `initialize` still answers with 2025-03-26 whatever version the client
  offers. Negotiating a newer version changes what a real client does, so it
  is a separate release.

## [1.2.82] - 2026-12-11

### Fixed
- A request body that is valid JSON but not an object (a batch array, a
  number, a string, `null`) made the authentication middleware raise
  `AttributeError` (`payload.get` on a list) and the client received a bare
  `500 Internal Server Error` before the handler could answer. The body is
  now treated as having no method: on `/mcp` the request gets the usual 401,
  and on `/mcp/{server}` it reaches the handler, which answers `-32600`
  (added in 1.2.81). Found by calling a batch array against the running
  gateway after the 1.2.81 release.

## [1.2.81] - 2026-12-11

### Fixed
- `tools/call` for an unknown tool returned `-32601` (method not found). Every
  MCP revision from 2025-03-26 to 2026-07-28 specifies `-32602` (invalid
  params, "Unknown tool"). Codex-style direct calls, where the tool name is
  the JSON-RPC method itself, keep `-32601` because there the name really is
  an unknown method.
- `resources/read` for a missing resource returned `-32602`. Revisions before
  2026-07-28 specify `-32002`, and 2026-07-28 tells clients to accept it from
  servers for backwards compatibility, so `-32002` is now returned.
- Unparseable JSON is now a parse error (`-32700`, `id: null`) and a body that
  is valid JSON but not a request object, such as a batch array (batching is
  not supported and was removed from the spec in 2025-06-18) or a number, is
  `-32600`; both used to surface as an internal error (`-32603`).
- The request `id` is now echoed in every error. An id of `0` was replaced by
  `1` for unknown methods because of a truthiness check, and unexpected
  errors always carried `id: 1`.
- `params` that is not an object now gives `-32602` instead of an internal
  error.
- `initialize` reported `serverInfo.version` as a hard-coded `"2.0.0"`; it now
  reports the installed package version.

### Not changed
- Unknown methods still get `-32601` with HTTP 200 and the gateway does not
  answer `server/discover` or reject `MCP-Protocol-Version: 2026-07-28`. A
  2026-07-28 client probes with `server/discover` first and falls back to
  `initialize` only because that error is not one it recognises.

## [1.2.80] - 2026-12-11

### Fixed
- The gateway read only the first page of `tools/list`, `resources/list`,
  `prompts/list` and `resources/templates/list` from a backend. A backend
  that paginates (returns `nextCursor`) therefore lost every item after the
  first page without any error. All pages are now followed, with a repeated
  cursor stopping the loop and a cap of 50 pages per call. A backend that
  does not paginate still costs one request, and a failing later page keeps
  the items already collected. Towards clients nothing changes: the gateway
  returns the combined list in one response, which pagination leaves to the
  server.
- `resources/read` only worked for URIs that appeared in `resources/list`.
  A client may read any URI built from an advertised resource template, so
  such a URI was reported as not found. When no listed resource matches, the
  gateway now routes the URI to the backend whose template fits it (RFC 6570
  operators `{x}`, `{+x}`, `{#x}`, `{/x}`, `{.x}`, `{;x}`, `{?x}`, `{&x}`).
  A listed resource still wins over a template match.

## [1.2.79] - 2026-12-11

### Security
- Access tokens are now bound to this gateway as their audience (RFC 8707,
  MCP authorization spec). The `resource` a client sends to `/authorize` is
  carried through the login form (it used to be dropped from the form's
  action URL, so it never reached the request that issues the code), stored
  with the authorization code, and written into the access token as `aud`.
  Any resource under the gateway's public origin (`/mcp`, `/mcp/{server}`)
  maps to one audience, the public URL.
- The MCP endpoints reject a token whose `aud` names something other than
  this gateway (401). Tokens with no `aud` keep working, so every token
  already issued stays valid and clients that do not send `resource` are
  unaffected. An unrecognised or foreign `resource` is logged and ignored,
  never an error, so an unusual value cannot break login.
- Fixed: the login form dropped `resource` after a wrong password too; the
  error re-render now keeps it.

### Notes
- This is the permissive first stage. Tokens minted through the refresh
  grant do not carry `aud` yet, so requiring it is deferred until refresh
  propagates the audience. The `authorization_codes` table gains a
  `resource` column automatically on startup.

## [1.2.78] - 2026-12-11

### Added
- Pre-built Docker images for `linux/amd64` and `linux/arm64`, published to
  `ghcr.io/loglux/authmcp-gateway` by a GitHub Actions workflow on every
  `v*` tag (`latest`, `1.2`, `1.2.78`, ...). No local build needed; see the
  new "Pre-built Docker image" section in the README.

### Fixed
- `Dockerfile` hard-coded the x86-64 Tailwind CLI binary, so the image could
  not be built for arm64. The binary now follows the build platform, and the
  download fails the build on a bad response instead of saving an error page
  as the executable.
- `make typecheck` reported 5 mypy errors (newer mypy/PyJWT typings) in
  `auth/jwt_handler.py` and `auth/cimd.py`. `jwt_handler` now raises a clear
  `ValueError` if the configured algorithm's key is missing instead of
  passing `None` to PyJWT. No behaviour change for valid configurations.

## [1.2.77] - 2026-12-11

### Security
- Redirect URIs are now validated per the MCP authorization spec / OAuth 2.1:
  `https` anywhere, `http` only for `localhost`, `127.0.0.1` and `::1`.
  Private-use schemes for native apps (`cursor://...`, RFC 8252 section 7.1)
  stay allowed; `javascript:`, `data:`, `file:` and similar are rejected, as
  are fragments. Enforced when a client registers through DCR and when a
  CIMD client's redirect URI is used at `/authorize`. Clients already
  registered keep working: a non-compliant redirect URI on a stored client
  only logs a warning, so existing installs are not broken by an upgrade.
- The authorization response now includes `iss` (RFC 9207), equal to the
  `issuer` in the server metadata, so a client can detect an
  authorization-server mix-up. Both discovery documents advertise
  `authorization_response_iss_parameter_supported`.
- Both discovery documents now advertise `client_id_metadata_document_supported`.
  CIMD has been implemented since 1.2.34 but clients that read the metadata
  could not tell.

## [1.2.76] - 2026-12-11

### Fixed
- `tools/list` built each tool from a fixed whitelist (name, description,
  inputSchema, annotations), so everything else a backend sent was dropped
  on the way to the client: `title`, `outputSchema` (clients could not
  validate `structuredContent`), `icons`, `_meta`, and any field added by
  later MCP revisions. Tools now pass through every backend field except
  the gateway's own `_server_*` bookkeeping. Empty `annotations` are still
  omitted, so a tool that only used the old fields serialises exactly as
  before.
- `resources/list`, `resources/templates/list` and `prompts/list` stripped
  every underscore-prefixed key, which removed the spec-defined `_meta`
  together with the gateway's `_server_*` keys. `_meta` is now kept.
- `completion/complete` dropped `context.arguments` (the already-resolved
  arguments the spec sends so a backend can complete dependent fields).
  It is now forwarded to the backend when the client sends it.

### Not changed
- `tools/call` still sends the backend only `name` and `arguments`. The
  client's `_meta.progressToken` is deliberately not forwarded: the gateway
  does not relay backend progress notifications, so forwarding the token
  would only make backends emit progress nobody receives.

## [1.2.75] - 2026-12-11

### Added
- `MCP-PROTO` log line on every request to `/mcp` and `/mcp/{server}`
  (before authentication, so rejected requests are counted too): the
  `MCP-Protocol-Version` header, the `protocolVersion` a client declares on
  `initialize`, the keys of `params._meta`, whether `Mcp-Session-Id` was
  sent, and a truncated user agent. Observation only, no behaviour change.
  Purpose: find out which MCP revisions real clients (claude.ai, ChatGPT,
  Codex, Claude Code) speak before adding support for 2026-07-28. Credentials
  are never logged.

## [1.2.74] - 2026-10-20

### Fixed
- `security/mcp_auditor.py::test_valid_token` had its branch order swapped:
  a plain `status == 200` check came before the JSON-RPC-error check, so
  the error-check branch was unreachable. A provided bearer token that got
  a JSON-RPC-level error back in a 200 response was reported as "✅ Token
  works" instead of surfacing the actual error. Found while reviewing the
  MCP Security Audit feature; all other tests in the same file already had
  the correct order.
- `scripts/test_mcp_security.py` and `scripts/test_mcp_security.sh` (the
  standalone CLI/bash security-testing tools, intentionally independent of
  the `authmcp-gateway` package so they can run against any MCP server
  without installing it) still hardcoded the stale MCP protocol revision
  `2024-11-05` in their `initialize` test, left behind when `mcp_auditor.py`
  picked up the shared `MCP_PROTOCOL_VERSION` constant in 1.2.72. Updated
  both to the current revision `2025-03-26`.

### Added
- `scripts/test_mcp_security.py --json FILE` now actually exists. It was
  documented in `docs/internal/Security-Testing.md` (including a GitHub
  Actions example) but was never implemented.

## [1.2.73] - 2026-10-20

### Fixed
- `admin/mcp_activity_api.py::api_mcp_stats` renamed `total_requests` →
  `requests_24h` and `avg_response_time_ms` → `avg_response_time` for the
  dashboard (commit `6efb183`, 2026-02-17, admin-routes split), but the MCP
  Activity page (`mcp_activity.html`) reads the same endpoint and expects
  the original field names. Since then, "Requests/min" and "Total (Last
  hour)" on that page always showed 0 regardless of real traffic. The
  response now includes both the renamed and original keys.
- Same endpoint only included `top_tools` when called with
  `include_top_tools=true`; the MCP Activity page's fetch never passed
  that flag, so "Top Tools (1h)" was always empty there. Its `loadStats()`
  now requests `include_top_tools=true`.
- "By Server (1h)" on the MCP Activity page had no backing data at all —
  `get_mcp_request_stats()` never computed a per-server breakdown.
  Implemented it (grouped by server name, requests with no matching
  server bucket under "Unknown") and wired it into `api_mcp_stats`.

### Added
- `test_get_mcp_request_stats_by_server` and an extra assertion in
  `test_get_mcp_request_stats` covering the new `by_server` field.

## [1.2.72] - 2026-10-08

### Changed
- Centralized the MCP `protocolVersion` string ("2025-03-26") into a
  single constant, `mcp._protocol.MCP_PROTOCOL_VERSION`, used by
  `mcp/proxy.py`, `mcp/health.py`, `mcp/handler.py`, and
  `security/mcp_auditor.py`. Previously it was duplicated as a literal
  in each file — `mcp_auditor.py`'s unauthorized-initialize probe had
  drifted to a stale `"2024-11-05"` in the process. No behavior change
  for proxy/health/handler (same value); the auditor probe now sends
  the same revision the gateway actually negotiates.

## [1.2.71] - 2026-10-07

### Fixed
- `pyproject.toml`: `[build-system] requires` floor raised from
  `setuptools>=68.0` to `setuptools>=77.0.1`. The project declares
  `license = "MIT"` + `license-files` (PEP 639 SPDX-style fields), which
  setuptools only started parsing correctly at 77.0.1 — versions 68.2.2
  through 76.1.0 fail `read_configuration()` on this `pyproject.toml` with
  `project.license must be valid exactly by one definition`. `make build`
  / `make publish` never hit this locally because they run with
  `--no-isolation` and reuse whatever setuptools is already installed, but
  a plain `pip install -e .` in a fresh venv (the documented dev-setup
  path) could fail depending on the resolved setuptools version.
- `mcp/proxy.py` (`_proxy_jsonrpc()`) and `mcp/health.py`
  (`check_server()`): session recovery now also triggers on HTTP 404 when
  the failing request carried an `Mcp-Session-Id` header, not just on
  HTTP 400 with `"session"` in the body. Per the MCP Streamable HTTP spec
  (Session Management, rev 2025-03-26 — the revision this gateway
  negotiates), a backend that terminated a session **must** answer 404 to
  a request still carrying that session id; only the 400 case was
  previously handled. A 404 on a request with no session header is still
  treated as a genuine routing error and passed through unchanged. Thanks
  to @jnloos (#5).

### Added
- 4 new tests covering the 404 recovery path: 2 in
  `tests/integration/test_mcp_proxy_more.py`, 2 in
  `tests/integration/test_mcp_health.py` (one recovery case and one
  negative/no-session case per module).

## [1.2.70] - 2026-05-10

### Fixed
- `rate_limiter.RateLimiter.check_limit()` now accepts an `ip_address`
  keyword argument and writes that as `security_events.ip_address` when
  it logs a `rate_limited` event. Previously the *bucket identifier* —
  callers compose `f"<endpoint>:{client_ip}"` to keep per-endpoint
  counters isolated — was logged verbatim, so the admin Security Logs
  table showed `register:9.9.9.9` / `oauth_login:9.9.9.9` instead of
  the real IP. All seven call sites (auth/endpoints, auth/dcr_endpoints,
  auth/authorize_endpoint, admin/login, app.py) pass `ip_address=client_ip`
  now. Identifier-only callers keep the old behavior (fallback to
  identifier) for backwards compatibility.

### Changed (test infrastructure)
- `tests/conftest.py` gained an autouse `_isolate_global_config` fixture
  that wipes the `config._config_instance` singleton and points
  `AUTH_SQLITE_PATH` at a per-test tmp file. Without this fixture, code
  under test that reaches the AppConfig via `get_config()` (rate limiter,
  security logger) lazy-loaded `.env` from cwd — when pytest ran from
  the project root, that resolved to the same `data/auth.db` mounted
  into the live container, and the test suite silently wrote
  `rate_limited` events with `ip_address=ip1` / `9.9.9.9` and OAuth
  audit-log entries with `username=alice/dave/x` into prod.
- Verified: with the fixture, `pytest tests/unit/test_rate_limiter.py`
  produces zero new rows in `data/auth.db.security_events` (before the
  fix, every limit-exceeded test path added one).

### Operational (one-shot)
- Cleaned existing test pollution from prod state:
  - `data/logs/auth.log`: 283 of 389 entries removed (alice/dave/x users,
    `client.example.com` redirects, `chatgpt.com/callback` test redirect).
  - `data/logs/auth.log.2026-05-09` (rotated): 283 of 533 entries removed.
  - `security_events`: 99 rows deleted (`ip_address` in `{ip1, 9.9.9.9}`
    or `:ip1` / `:9.9.9.9` suffix).
  - `auth_audit_log`: 1 row deleted.
  - Backups stashed under `/tmp/authmcp-cleanup-backup/` on the host.

### Added
- Two regression tests in `tests/unit/test_rate_limiter.py`:
  - `test_security_event_logs_clean_ip_not_composite_identifier`
  - `test_security_event_falls_back_to_identifier_when_ip_not_passed`

## [1.2.69] - 2026-05-10

### Fixed
- `mcp/handler.py`: catch-all branch for unknown `notifications/*` methods
  (any notification other than `notifications/initialized`, sent without
  an `id`) returned `JSONResponse(status_code=204, content={})`. That
  emits an `{}` body with `Content-Length: 2`, but RFC 7230 §3.3.2 forbids
  a body on `204 No Content`. uvicorn/h11 enforces this and raised
  `LocalProtocolError: Too much data for declared Content-Length` on send,
  surfacing as `Exception in ASGI application` in the logs after the
  client had already received its 204. Replaced with `Response(status_code=204)`
  (matches the existing happy-path on line 61 for `notifications/initialized`).
- Reproduced live against the running container with
  `curl POST /mcp -d '{"jsonrpc":"2.0","method":"notifications/cancelled"}'`;
  fix verified by re-running the same request and confirming no exception.

### Added
- Regression test `test_dispatch_other_notification_without_id_returns_204_no_body`
  in `tests/integration/test_mcp_handler.py` — asserts both
  `status_code == 204` and `body == b""` for the catch-all path.

### Notes
- TDD: failing test written first, fix applied, test passes.
- One-line source change; CHANGELOG kept verbose because the failure
  mode (success status to client + ASGI exception in logs) is the kind
  of bug that's easy to misdiagnose later.

## [1.2.68] - 2026-05-10

### Fixed
- `init_mcp_database` now creates the `backend_mcp_token_audit` table.
  Previously the table was created **only** by the one-shot migration
  script `scripts/migrate_add_refresh_tokens.py`, so a fresh deployment
  that never ran the migration would silently swallow every
  `log_token_audit()` call (the function has a broad `except` that
  logs at ERROR and rolls back). Existing installs already have the
  table — `CREATE TABLE IF NOT EXISTS` is a no-op for them.
- The two indexes from the migration (`idx_backend_token_audit_server`,
  `idx_backend_token_audit_timestamp`) are also created in init now.

### Added
- 26 new tests for `mcp/store.py` covering server CRUD, tool mappings,
  user permissions, the token-audit log, and the proactive-refresh
  query. `mcp/store.py`: 0% → 90% coverage.
- Notable assertions:
  - `auth_token` round-trips through Fernet (test reads the raw column
    value back and checks the plaintext is **not** in the ciphertext).
  - `update_mcp_server(...)` rejects column names outside its
    whitelist with `ValueError` (SQL-injection guard).
  - `list_mcp_servers(user_id=...)` respects explicit-deny rows but
    defaults to allowed when no permission row exists.
  - `get_servers_needing_refresh(threshold_minutes=10)` returns only
    servers with both `token_expires_at` within the window AND a
    `refresh_token_hash` (no point waking up a server that can't refresh).
- Bug-discovery story: writing the audit-table tests is what surfaced
  the `init_mcp_database` gap. Tests caught a real defect.

### Notes
- 262 + 26 = 288 tests pass. mypy still 0.

## [1.2.67] - 2026-05-09

### Added
- 18 new pure-ASGI tests for `middleware.py` (`McpAuthMiddleware` +
  `ContentTypeFixMiddleware`). Brings the file from 0% → 83%
  coverage. The middleware is the auth gate every MCP request hits,
  so this is the highest-leverage 244-line file in the codebase.
- Test layout: tests don't spin up Starlette or uvicorn — they invoke
  the middleware's `__call__(scope, receive, send)` directly with
  hand-built ASGI scopes and a `_RecordingApp` inner app that records
  whether it was called. A `_drive` helper collects every `send`
  message so tests can assert on status / headers / body without a
  live event loop.
- `McpAuthMiddleware` coverage:
  - websocket scope passes through (non-HTTP)
  - `/.well-known/...` bypasses auth (OAuth discovery)
  - `/health` bypasses auth
  - `/admin/...` bypasses (its own `AdminAuthMiddleware` handles it)
  - disallowed `Origin` → 403 with no inner-app call
  - global `auth_required=False` toggle bypasses every gate
  - `/mcp` without bearer token → 401 with proper
    `WWW-Authenticate: Bearer resource_metadata="..."` header
  - `/mcp` + valid HS256 JWT → forwards to inner app
  - static bearer token (`STATIC_BEARER_TOKENS`) accepted without
    JWT verification
  - blacklisted JTI in DB → 401
  - garbage JWT → 401
  - server-specific endpoint `/mcp/<server>` `tools/call` without
    token → 401 (but `initialize` passes through pre-auth for
    handshake)
  - `trusted_ips` bypasses `tools/call` token requirement
  - `tools/list` response is buffered and gets `securitySchemes`
    with `oauth2` + parsed scopes injected into every tool
- `ContentTypeFixMiddleware` coverage:
  - POST `/mcp` with `application/octet-stream` is rewritten to
    `application/json` before passthrough
  - non-`/mcp` paths pass through unchanged
  - websocket scopes pass through

### Notes
- 244 + 18 = 262 tests pass. mypy still 0.

## [1.2.66] - 2026-05-09

### Added
- 9 more tests for `auth/endpoints.py`. Covers the rate-limit branches
  and the OAuth `authorization_code` grant flow that 1.2.65 left
  uncovered. `auth/endpoints.py`: 52% → 67% coverage.
- Rate-limit tests (3): each enables `rate_limit.enabled=True` with a
  per-window limit of 1 and asserts the second request returns 429
  with `RATE_LIMIT_EXCEEDED` / `too_many_requests` and a `Retry-After`
  header. Covers `/auth/register`, `/auth/login`, and `/oauth/token`
  password grant. New `fresh_rate_limiter` fixture resets the global
  rate limiter before/after each test so prior requests don't leak.
- `/oauth/token` `authorization_code` grant tests (5):
  - 400 `invalid_request` on missing `code`.
  - 400 `invalid_request` on missing `client_id` or `redirect_uri`.
  - 401 `invalid_client` on a non-DCR + non-URL `client_id` (the
    "unknown client" rejection path).
  - 400 `invalid_grant` when the auth code isn't in the DB
    (URL-based public client, validation passes but verification
    fails).
  - End-to-end happy path with PKCE: register a user, mint an auth
    code via `generate_authorization_code` with an S256 challenge,
    exchange it for an `access_token` + `refresh_token`. New
    `authcode_db` fixture adds `authorization_codes` table.
- `/auth/me` (1): expired-token branch — encode a JWT with `exp` in
  the past via PyJWT, assert the response is 401 `TOKEN_EXPIRED`.

### Notes
- 235 + 9 = 244 tests pass. mypy still 0.
- `auth/endpoints.py` 0% (1.2.64) → 52% (1.2.65) → 67% (this release).

## [1.2.65] - 2026-05-09

### Added
- 18 new integration-style tests for `auth/endpoints.py`. Brings the
  largest still-uncovered file from 0% → 52% coverage. Total
  coverage 46% → 48%.
- Test layout: each test builds a real Starlette `Request` (so
  `request.headers`, `request.scope.client`, `request.app.state.config`
  behave like in production) but stubs `request.json` / `request.form`
  to return fixture payloads — no live ASGI server, no router, no
  middleware indirection.
- Coverage by endpoint:
  - `/auth/register`: blocked when `allow_registration=False`, weak
    password 400, happy path (verifies `is_superuser=False` for
    public registration), 409 on duplicate username.
  - `/auth/login`: invalid credentials 401, happy path returns valid
    JWT signed with the configured secret, account-disabled 403.
  - `/auth/refresh`: invalid token 401, happy path issues a new
    access token (and intentionally omits a new refresh token from
    the response).
  - `/auth/logout`: invalid access token 401, happy path blacklists
    the access token's JTI in the DB.
  - `/auth/me`: missing token 401, valid token returns OIDC-shaped
    payload (`sub`, `preferred_username`, `name`, `email_verified`),
    blacklisted token 401 (`TOKEN_REVOKED`).
  - `/oauth/token`: missing `grant_type` 400, password grant via
    form-data (the OAuth2 standard, what Claude Desktop sends),
    invalid creds → `invalid_grant` 401, refresh-token grant
    happy path.

### Notes
- 217 + 18 = 235 tests pass. mypy still 0.

## [1.2.64] - 2026-05-09

### Added
- 14 new tests for `setup_wizard.py`, the first-run admin-creation flow.
  Brings the file from 0% → 100% coverage. Coverage:
  - `is_setup_required`: empty DB, populated DB, missing config, and
    `sqlite3.OperationalError` (returns False — wizard does not open
    on transient DB failure, which is the safer default).
  - `setup_page`: redirects to `/admin` when setup is done; serves the
    HTML form when an admin still needs to be created.
  - `create_admin_user`:
    - 403 when users already exist.
    - 400 on missing username/email/password.
    - 400 with policy error when password is too weak.
    - 201 happy path: user is persisted with `is_superuser=1`,
      `full_name` carried through, response carries `user_id`.
    - 500 on `sqlite3.Error` from `create_user`, surfaces the error
      message in the body.
    - Password-policy overlay from `SettingsManager` actually tightens
      validation (test forces `min_length=100` and rejects an
      otherwise-strong password).
    - When `SettingsManager` is uninitialized (`RuntimeError`), the
      endpoint falls back to `AppConfig` defaults rather than 500ing.

### Notes
- 203 + 14 = 217 tests pass. mypy still 0.
- Request mocks are hand-rolled `SimpleNamespace` objects rather than
  Starlette `TestClient` — none of the tests need real ASGI routing,
  middleware, or a live event loop, just the `request.app.state.config`
  / `await request.json()` surface.
- File-level coverage:
  - `cli.py` 96% (1.2.63).
  - `setup_wizard.py` 100% (this release).

## [1.2.63] - 2026-05-09

### Added
- P1.4: 17 new tests for `cli.py` (entry point for the
  `authmcp-gateway` command), bringing the file from 0% → 96%
  coverage. The CLI is the only user-facing surface that wasn't
  covered, and a regression there breaks installation silently.
  Tests cover:
  - `main()` argparse dispatch — no-command help/exit-1, plus
    dispatch to `start` / `init-db` / `create-admin` / `version`.
  - `start_server` — `uvicorn.run` arg passthrough (host, port,
    log-level lowercased, reload), `dotenv.load_dotenv` only called
    when `--env-file` exists, `LOG_LEVEL` env propagation, the
    `0.0.0.0 → localhost` cosmetic display.
  - `init_database` — real SQLite schema creation in a temp dir
    plus `sqlite3.OperationalError` → exit 1 with friendly message.
  - `create_admin_user` — DB-missing abort, duplicate-username
    abort, interactive password mismatch, interactive password
    match, non-interactive `--password` happy path producing a
    user with `is_superuser=1`.
  - `show_version` — installed version path and the
    `PackageNotFoundError` → "Version: unknown" fallback.
- External side effects (`uvicorn`, `dotenv`, `getpass.getpass`) are
  mocked via `monkeypatch.setitem(sys.modules, ...)` and
  `monkeypatch.setattr`. DB-touching tests use the real
  `initialized_db` fixture so the SQLite schema and user-creation
  paths are exercised end-to-end.

### Notes
- 186 + 17 new tests = 203 total. mypy still 0.
- Coverage: 44% → ~45% (cli.py was 101 statements / 6053 total).

## [1.2.62] - 2026-05-09

### Security
- **Audit A2 — stop storing plaintext JWTs at rest.** The
  `user_access_tokens.access_token` and
  `admin_access_tokens.access_token` columns held the raw JWT for
  every issued session. The columns were dead storage:
  `get_user_access_token` / `get_admin_access_token` only ever
  selected `(token_jti, expires_at)`, and `_try_reuse_current_token`
  only compared on `token_jti`. The full bearer token in those
  columns was never used by the application — but anyone who got
  read access to the SQLite file would have walked away with valid
  bearer tokens for every active session.
- `upsert_user_access_token` / `upsert_admin_access_token` already
  inserted an empty string for the column (the function still
  accepted the `access_token` parameter for signature stability,
  but discarded it before the `INSERT`). This release adds a one-time
  migration in `init_database` that scrubs any plaintext rows
  written by older builds:
  ```sql
  UPDATE user_access_tokens  SET access_token = ''
   WHERE access_token IS NOT NULL AND access_token != '';
  UPDATE admin_access_tokens SET access_token = ''
   WHERE access_token IS NOT NULL AND access_token != '';
  ```
  Cleared row counts are logged at INFO so operators can tell
  whether legacy plaintext was in their DB. The migration is
  idempotent — subsequent inits do nothing.

### Notes
- 184 + 2 new TDD tests pass (186 total). Tests in
  `tests/test_user_store.py`:
  - `test_upsert_user_access_token_does_not_store_plaintext` —
    asserts the function strips the plaintext even when callers
    pass it.
  - `test_init_database_clears_existing_plaintext_access_tokens` —
    inserts a legacy plaintext row by hand, re-runs init, and
    verifies it was scrubbed.
- mypy: still 0 errors.
- Other token columns reviewed and confirmed safe:
  - `mcp_servers.auth_token` — Fernet-encrypted ✓
  - `mcp_servers.refresh_token_encrypted` — Fernet-encrypted ✓
  - `users.password_hash`, `refresh_tokens.token_hash`,
    `client_secret_hash`, `mcp_servers.refresh_token_hash` — hashes,
    not plaintext ✓

## [1.2.61] - 2026-05-09

### Changed
- mypy cleanup (Admin + misc, **final batch**): cleared the last 8
  errors across 6 files. **mypy: 0 errors across 52 source files.**
- One real defensive hardening: `admin_auth.py` had the same
  `int(payload.get("sub"))` gap as `auth/endpoints.py` and
  `admin/user_pages.py` — would crash on `int(None)` for a
  malformed admin JWT. Now guards with `if not sub:` and returns
  the standard `_unauthorized` response.
- `setup_wizard.py:setup_page` declared `-> HTMLResponse` but already
  returned `RedirectResponse` when setup was complete. Widened to
  `Response` (same fix applied to `user_portal` in 1.2.55).
- `admin/mcp_tokens_api.py:api_get_token_audit_logs` reassigned
  `server_id` from `Optional[str]` → `int` in-place. mypy can't
  type-narrow across reassignment. Renamed the raw value to
  `server_id_raw` and built the `Optional[int]` cleanly.
- `admin/routes.py` `get_config` and the `api_error_handler`
  decorator wrapper had `[no-any-return]` because Starlette's
  `request.app.state` is typed `Any`. Added explicit
  `cast(AppConfig, ...)` and `cast(JSONResponse, ...)`.
- `app.py:_sorted_scopes` declared `extra_excluded: set =
  frozenset()` — `frozenset` is not a `set`. Switched to
  `AbstractSet[str]` so callers can pass either, and the default
  `frozenset()` is type-correct.
- `app.py` JWKS `serialization.load_pem_public_key(...)` —
  cryptography's typeshed stubs don't expose this re-export at the
  module level even though it's part of the public API. Tagged
  with `# type: ignore[attr-defined]`.

### mypy campaign complete
- Started in 1.2.52 at 135 errors across 23 files.
- 10 releases (1.2.52–1.2.61) covering Auth, MCP, Admin, security,
  config, and app boot layers.
- 8 real defensive-coding gaps closed along the way:
  - Three `int(payload.get("sub"))` crash sites (admin_auth,
    auth/endpoints ×2, admin/user_pages).
  - `asyncio.gather(return_exceptions=True)` BaseException leakage
    in 4 fan-out sites (proxy.py + health.py + token_refresher.py).
  - `get_mcp_server` None-deref in proxy.py 401 retry and health.py
    401 retry.
  - `auth/authorize_endpoint.py` accepting `UploadFile` in the
    `username` form field.
  - `mcp/proxy.py:read_resource` declared `-> Dict` but actually
    returned `Tuple` — caller already unpacked.

### Notes
- mypy: 8 -> 0 errors. 184 tests pass.
- `make typecheck` is now part of the green-build set.

## [1.2.60] - 2026-05-09

### Changed
- mypy cleanup (Auth domain): cleared all 16 errors across 6 files.
  Two real defensive-coding hardenings, rest is annotation work.
- Real hardening (same pattern as `admin/user_pages.py` in 1.2.55):
  `auth/endpoints.py` had two `int(payload.get("sub"))` sites
  (refresh-token and `/auth/me`) that would crash on `int(None)`
  for a malformed JWT that slipped past `verify_token` without a
  `sub` claim. Now each guards on `if not sub: return 401` first.
- `auth/authorize_endpoint.py` form parsing accepted Starlette
  `UploadFile | str | None` and passed straight into DB / hashing
  helpers typed `str`. Tightened guard to
  `not isinstance(username, str) or not isinstance(password, str)`
  so file uploads under the `username` field name (which would have
  reached `bcrypt.checkpw` as bytes) now return the standard
  "Username and password are required" error.
- `auth/authorize_endpoint.py` `_show_login_form_with_error` did
  `form_html.body.decode("utf-8")` — `.body` is `bytes |
  memoryview`. Added `bytes(body) if isinstance(body, memoryview)
  else body` so memoryview-backed responses don't crash with
  `AttributeError: 'memoryview' object has no attribute 'decode'`.
- `auth/dcr_endpoints.py` `get_client` had the `(client, error)
  tuple` invariant gap from
  `_require_registration_token` — added `assert client is not None`
  after the error guard.
- Bookkeeping casts:
  - `auth/user_store.py:create_user` — `cast(int, cursor.lastrowid)`.
  - `auth/client_store.py:delete_oauth_client` — `bool(rowcount > 0)`.
  - `auth/cimd.py` `_check_target` — `cast(str, info[4][0])`
    (socket sockaddr[0] is typed `str | int`, but for AF_INET / AF_INET6
    it's always the address string).
  - `auth/cimd.py:fetch_client_metadata` — `cast(Dict[str, Any], metadata)`
    on the json() result before returning into the typed slot.
- `auth/endpoints.py:register_user` — `_error_response(400, error_msg
  or "Password does not meet policy", ...)` so the `Optional[str]`
  from `validate_password_strength` doesn't leak into the `str`-typed
  `detail` arg.

### Notes
- mypy: 25 -> 9 errors. 184 tests pass.

## [1.2.59] - 2026-05-09

### Changed
- mypy cleanup (MCP domain): cleared all 10 errors across `mcp/health.py`,
  `mcp/crypto.py`, and `mcp/token_refresher.py`. One real defensive-coding
  hardening, the rest are annotation work.
- Real bug caught: `mcp/health.py` 401-retry path overwrote `server` with
  the result of `get_mcp_server(self.db_path, server_id)` without a None
  check — the same pattern already fixed in `mcp/proxy.py` in 1.2.53.
  Server can be deleted / lose permissions during the refresh window;
  before this fix, the retry POST would dereference None. Now logs and
  raises `RuntimeError("server vanished mid-refresh")` so the outer
  health-check catch handles it cleanly.
- `mcp/health.py` `asyncio.gather(return_exceptions=True)` filters in
  `check_all_servers` now use `isinstance(r, BaseException)` (not
  `Exception`). Same correction as 1.2.53 — `BaseException` is what
  gather actually returns and what mypy narrows.
- `mcp/token_refresher.py` proactive refresh loop: same gather fix
  (`isinstance(result, BaseException)`).
- `mcp/health.py` `_initialize_session` returned `Any` from
  `httpx.Headers.get(...)` into a `-> str` slot. Wrapped in
  `cast(str, ...)`.
- `mcp/health.py` `_health_checker: HealthChecker = None` →
  `Optional[HealthChecker] = None` (PEP 484 implicit-Optional).
- `mcp/crypto.py` 3 sites: `Fernet.encrypt(...).decode()` /
  `Fernet.decrypt(...).decode()` typed `Any` by the cryptography stubs.
  Wrapped each in `cast(str, ...)` since the chain always yields a
  decoded str on success.

### Notes
- mypy: 35 -> 25 errors. 184 tests pass.

## [1.2.58] - 2026-05-09

### Changed
- mypy cleanup: cleared all 6 errors in `mcp/store.py`. Pure type
  annotations, no behaviour change.
- 4× `cast(int, cursor.lastrowid)` / `cast(int, row[0])` for SQLite
  reads where mypy sees `Any | None` but the call site is right
  after an `INSERT` (so `lastrowid` is guaranteed populated). Sites:
  `create_mcp_server`, `create_tool_mapping`, `set_user_mcp_permission`,
  `get_tool_mapping`.
- `update_server_health` builds a `fields = {...}` dict whose
  initial value type is `str | None` (status, ISO timestamp,
  optional error). It then conditionally adds `tools_count` (int) —
  mypy rejected the int assignment. Annotated `fields: Dict[str,
  Any]`.
- `delete_tool_mapping` returned `cursor.rowcount > 0` which mypy
  inferred as `Any` (rowcount is exposed as `Any` by some sqlite3
  stubs). Wrapped in `bool(...)`.

### Notes
- mypy: 41 -> 35 errors. 184 tests pass.

## [1.2.57] - 2026-05-09

### Changed
- mypy cleanup: cleared all 8 errors in `mcp/handler.py`. Two
  signature corrections that bring the type hints in line with what
  the code already does.
- `handle_request(...) -> JSONResponse` → `-> Response`. The
  notifications branch already returns a 204 plain `Response` (per
  JSON-RPC spec, notifications must not have a body), and the
  top-level dispatcher routes through this method, so widening to
  the `Response` base class matches reality. The docstring spells
  out the two response shapes.
- `_log_mcp(... request_id: Optional[str] = None)` →
  `request_id: Union[int, str, None] = None`. JSON-RPC 2.0 §4 allows
  the `id` field to be a string, number, or null, and all 7 internal
  callers pass `jsonrpc_id` (typed `int`) — the `str(request_id)`
  cast inside the function already handles the conversion. The old
  signature was lying about what callers actually pass.

### Notes
- mypy: 49 -> 41 errors. 184 tests pass. No behaviour change.

## [1.2.56] - 2026-05-09

### Changed
- mypy cleanup: cleared all 14 errors in `security/logger.py`. Pure
  bookkeeping fixes — no behaviour change.
- `cleanup_old_logs(...) -> Dict[str, int]` widened to
  `Dict[str, Any]` because the result mixes `int` (per-table counts)
  with a nested `Dict[str, int]` ("archived") and a `str` ("error").
- `get_security_events` and `get_mcp_requests` SQLite parameter
  lists annotated `params: List[Any]`. mypy was inferring
  `List[str]` from the first `params.append(severity)` and rejecting
  later integer/limit appends.
- `get_mcp_requests` parameter signatures fixed (PEP 484): three
  `: str = None` / `: bool = None` defaults made explicit Optional.
- Return annotation tightened from `-> list` to
  `-> List[Dict[str, Any]]`.
- File-fallback `requests = []` annotated `requests: List[Dict[str,
  Any]]`.

### Notes
- mypy: 66 -> 49 errors. 184 tests pass.

## [1.2.55] - 2026-05-09

### Changed
- mypy cleanup: cleared all 15 errors in `admin/user_pages.py`. Two
  patterns, one of which surfaced a real defensive-coding gap.
- `user_portal` was annotated `-> HTMLResponse` but already returned
  `RedirectResponse` in three branches (no token, admin user, JWT
  failure). Widened to `Response` and added a docstring noting the
  branches. No behaviour change.
- The `_verify_user_token_or_401(token, _config) -> (payload, error)`
  helper carries an undocumented invariant: `error is None ⟹ payload
  is not None`. mypy can't track that across tuple unpacking, so the
  three call sites were `payload.get(...)` on an `Optional[Dict]`,
  and downstream `int(payload.get("sub"))` /
  `username: str = payload.get("username")` were typed `Any | None`.
- Added explicit `assert payload is not None` after each
  `if error: return error` guard, plus proper validation:
  - `sub = payload.get("sub")` + 401 if missing → then `int(sub)`.
  - `username = payload.get("username") or ""` so the type is `str`,
    not `Optional[str]`. The pre-existing DB fallback path
    (`get_user_by_id` to look up username when missing) is preserved.
- This is a real hardening: previously `int(None)` and a `None`
  username could have crashed `get_or_create_user_token` /
  `rotate_user_token` if a malformed JWT slipped past `verify_token`
  with no `sub` claim. Now those return a clean 401.

### Notes
- mypy: 81 -> 66 errors. 184 tests pass.

## [1.2.54] - 2026-05-09

### Changed
- mypy cleanup: cleared all 21 errors in `security/mcp_auditor.py`.
- All 21 errors were a single inference issue: each test method built
  a `result = {...}` dict in multiple branches with mixed value types
  ("details" being `dict | None`, "message" being `str | None`).
  mypy locked in the dict shape from the first branch and rejected
  every later branch with a wider value type, then propagated that
  into the `self.results.append((status, name, message))` tuple-shape
  check.
- Fixed by adding `result: Dict[str, Any]` annotations before the
  first dict literal in each of the six test methods. This is the
  only change in the file — no behaviour difference.

### Notes
- mypy: 102 -> 81 errors. 184 tests pass.
- Same one-line annotation pattern likely fixes a chunk of the
  remaining offenders (`security/logger.py`, `admin/user_pages.py`,
  `mcp/handler.py`).

## [1.2.53] - 2026-05-09

### Changed
- mypy cleanup: cleared all 19 errors in `mcp/proxy.py`.
- Real bugs caught and fixed:
  - 3× `asyncio.gather(return_exceptions=True)` callsites in
    `get_aggregated_capabilities`, `list_tools`, `list_resources`,
    `list_prompts` were filtering with `isinstance(result, Exception)`
    — but `gather` returns `T | BaseException`, so KeyboardInterrupt
    / SystemExit / CancelledError would have leaked into `.items()`,
    `.extend()` and the formatter. Switched to
    `isinstance(result, BaseException)` so the type narrows correctly
    and these never escape into downstream "iterate / merge" code.
  - `read_resource` was annotated `-> Dict[str, Any]` but actually
    returned `Tuple[Dict[str, Any], Dict[str, Any]]` (response, server)
    — its single caller in `mcp/handler.py` already unpacked the tuple.
    Fixed annotation.
  - `_proxy_jsonrpc` 401-retry path overwrote `server` with the result
    of `get_mcp_server(...)` which can return `None`. Added explicit
    None check that aborts the retry instead of dereferencing None.
- `[no-any-return]` pulls cast to declared shapes via `typing.cast`
  (parse_sse_response, fetch tools / resources / prompts /
  resource templates, capabilities discovery, idempotency check).
- `[var-annotated]` locals annotated explicitly:
  - `caps: Dict[str, Any]`
  - `all_tools / all_resources / all_prompts: List[Dict[str, Any]]`
  - `result_keys: Union[List[Any], str]` (the diagnostic log line
    that holds either dict keys or "N/A").

### Notes
- No behaviour change. 184 tests pass.
- mypy: 131 -> 102 errors (proxy.py + downstream caller errors that
  the corrected `read_resource` signature also resolved).

## [1.2.52] - 2026-05-09

### Changed
- mypy cleanup (start of campaign): cleaned all 4 mypy errors in
  `auth/jwt_handler.py` — the foundational JWT module that every
  request flows through.
- 3× implicit Optional defaults made explicit:
  - `create_access_token(expire_minutes: int = None)` ->
    `expire_minutes: int | None = None`.
  - `create_refresh_token(expire_days: int = None)` ->
    `expire_days: int | None = None`.
  - `create_id_token(expire_minutes: int = None)` ->
    `expire_minutes: int | None = None`.
  PEP 484 prohibits implicit Optional and recent mypy enforces it.
- 1× `[no-any-return]`: `get_token_jti` was declared to return `str`
  but pulled out of a `dict[str, Any]`. Now wrapped in
  `typing.cast(str, payload["jti"])` to express that the JWT spec
  guarantees JTI is a string.

### Notes
- No behaviour change. 184 tests pass.
- mypy: 135 -> 131 errors. Per-release cleanup continues.

## [1.2.51] - 2026-05-09

### Changed
- Audit (A1 final batch): narrowed the last 6 broad `except Exception`
  clauses in the CLI surface and the setup wizard. Concludes the
  except-narrowing campaign that started in 1.2.35.
- `cli.py`:
  - `init-db` subcommand catch -> `(sqlite3.Error, OSError)`. Covers
    DB connection / schema-creation errors and missing parent dirs.
  - `create-admin` subcommand catch -> `(sqlite3.Error, ValueError)`.
    Covers DB errors and bcrypt's "password too long" `ValueError`.
  - `version` subcommand catch -> `PackageNotFoundError`. Stops
    masking unrelated import failures as "version: unknown".
- `setup_wizard.py`:
  - `is_setup_required` user-count probe -> `(sqlite3.Error, OSError)`.
    "DB doesn't exist yet" and real DB errors stay handled; a logic
    bug in `get_all_users` no longer silently triggers the setup flow.
  - Inline password-policy override (best-effort) ->
    `(RuntimeError, AttributeError, TypeError, KeyError)`. The block
    is intentionally permissive — it falls back to env-config policy
    on any failure — but stops eating MemoryError / SystemExit etc.
  - Top-level `create_admin_user` handler ->
    `(sqlite3.Error, ValueError, json.JSONDecodeError, TypeError,
    KeyError)`. Covers the request body parse + DB write paths.

### Notes
- No behaviour change on the happy path. 184 tests pass.
- A1 audit campaign complete: 100+ broad excepts narrowed across 17
  files / 17 releases (1.2.35–1.2.51). Remaining broad `except
  Exception` instances in the codebase are intentional boundary
  handlers (JSON-RPC dispatcher, async watchdog loops, security log
  fallbacks) where narrowing would harm correctness.

## [1.2.50] - 2026-05-09

### Changed
- Audit (A1 continued): narrowed broad `except Exception` clauses on
  the application boot / request middleware path so unexpected errors
  no longer hide as "JWKS empty" / "JWT verification failed" with no
  signal of what actually went wrong.
- `app.py` (2 sites narrowed, 1 left intentionally broad):
  - `_apply_dynamic_settings` boot wrapper narrowed to
    `(AttributeError, TypeError, ValueError, KeyError)` — these are the
    only ways a settings JSON can fail to mount onto the dataclass.
  - `/jwks.json` RS256 build narrowed to `(ValueError, TypeError,
    cryptography.exceptions.UnsupportedAlgorithm)` — covers malformed
    PEM, non-bytes encode and unsupported key algorithms; nothing else
    in the block can raise.
  - `rate_limit_cleanup()` async watchdog loop kept as broad
    `Exception` on purpose. Its job is to keep the loop alive on any
    cleanup failure; narrowing risks killing the long-lived task on
    an unforeseen error type.
- `middleware.py:313` JWT verification narrowed to
  `(jwt.PyJWTError, sqlite3.Error, ValueError, KeyError)` — covers
  every failure verifying / blacklist-checking a token.
- `admin_auth.py:107` admin-route auth narrowed to
  `(jwt.PyJWTError, sqlite3.Error, ValueError, KeyError, TypeError)`
  — `TypeError` covers `int(payload.get("sub"))` when `sub` is `None`.

### Notes
- No behaviour change on the happy path. 184 tests pass.
- 8 of the originally-flagged 14 audit-worthy catches have now been
  narrowed across 1.2.49 + 1.2.50; the remaining 6 in `cli.py` and
  `setup_wizard.py` are next.

## [1.2.49] - 2026-05-09

### Changed
- Audit (A1 continued): narrowed 7 broad `except Exception` clauses on
  the configuration / persistence path so unexpected error types are no
  longer silently swallowed.
- `config.py` (3 sites):
  - `JWTConfig.__post_init__` auto-create of `.env` — now `OSError`
    only.
  - `_load_jwt_keys` private/public RSA key file reads — now `OSError`
    only (`FileNotFoundError` was already handled separately above).
- `settings_manager.py` (4 sites):
  - `_load_settings` JSON file read narrowed to `(OSError,
    json.JSONDecodeError, ValueError)`. A corrupt or schema-broken
    `auth_settings.json` still falls back to defaults, but unknown
    runtime errors are no longer masked.
  - `_load_settings` initial-save, `_backfill_defaults` save, and
    public `save()` write paths narrowed to `OSError` only.
- `db.py` `get_db` context manager left as `except Exception`
  intentionally — that catch is a generic safety-net that must rollback
  the transaction for any error raised inside the `with` block (not
  just `sqlite3.Error`), so narrowing would break correctness.

### Notes
- No behaviour change on the happy path. 184 tests pass.
- Continues the broad-except narrowing campaign started in 1.2.35.

## [1.2.48] - 2026-05-09

### Changed
- Refactor: extracted four named exception-class tuples to a new
  module `mcp/_exceptions.py` so the recurring backend-failure catch
  sets are no longer duplicated across `mcp/proxy.py`, `mcp/health.py`,
  and `mcp/handler.py`:
  - `PROXY_TRANSPORT_ERRORS` — `(httpx.HTTPError, json.JSONDecodeError,
    ValueError, KeyError)` — used at 6 per-server fetch / broadcast
    sites in `mcp/proxy.py`.
  - `PROXY_DISCOVERY_ERRORS` — adds `RuntimeError` for backends that
    turn JSON-RPC errors into Python exceptions during initialize.
    2 sites (`proxy._fetch_capabilities_from_server`, health-check
    `_initialize_session`).
  - `PROXY_DISCOVERY_DB_ERRORS` — adds `sqlite3.Error` for paths that
    also cache to SQLite. 2 sites (handler `_handle_initialize`,
    health-check per-server fallback).
  - `PROXY_TOKEN_REFRESH_ERRORS` — `(httpx.HTTPError, sqlite3.Error,
    ValueError, KeyError)` for the OAuth2 refresh-retry block.
    2 sites (`proxy._proxy_jsonrpc`, health-check 401 retry).
- Total: 12 long literal tuples replaced with a single named constant
  per call site. Adding/removing a backend error class now needs one
  edit instead of 12.
- Cleanup: removed now-unused `import httpx` / `import json` /
  `import sqlite3` from `mcp/handler.py` and `mcp/health.py` (they
  were only referenced inside the literal except tuples).

### Notes
- No behaviour change. 184 tests pass. Final of three planned
  helper-extraction releases.

## [1.2.47] - 2026-05-09

### Changed
- Refactor: extracted `try_upgrade_password_hash()` helper in
  `auth/user_store.py`. Five identical try/except blocks across
  `auth/endpoints.py` (login + /oauth/token password grant),
  `auth/authorize_endpoint.py`, `admin/login.py`, and
  `admin/user_pages.py` are now a single call:
  ```python
  try_upgrade_password_hash(db_path, user["id"], upgraded_hash, username)
  ```
  Each call site shrinks from 5 lines to 1.
- Added module-level `logger` to `auth/user_store.py` (separate from
  the file-based audit logger) so the helper can surface DB-write
  failures via the standard logging stack.

### Security (incidental)
- `admin/login.py` admin-portal password-hash upgrade now narrows
  `except Exception:` to `sqlite3.Error` — the last broad catch I
  missed during the A1 pass on this file.

### Notes
- No behaviour change for documented paths. 184 tests pass. Second
  of three planned helper-extraction releases.

## [1.2.46] - 2026-05-09

### Changed
- Refactor: extracted `_verify_user_token_or_401()` helper in
  `admin/user_pages.py`. Three byte-identical try/except blocks
  (the JWT-verify + JTI-blacklist + admin-rejection sequence used
  by `/account/api/get-token`, `/account/api/regenerate`, and
  `/account/api/info`) collapsed into a single helper. Each call site
  now reads:
  ```
  payload, error = _verify_user_token_or_401(token, _config)
  if error:
      return error
  ```
- Hoisted `verify_token`, `decode_token_unsafe`, and
  `is_token_blacklisted` imports to module level (they're now used
  by the shared helper).

### Notes
- No behaviour change. 184 tests pass. This is the first of three
  planned helper-extraction releases motivated by patterns surfaced
  during the A1 narrowing pass.

## [1.2.45] - 2026-05-09

### Changed
- Closed `admin/user_pages.py` for the audit's A1 finding by narrowing
  all seven `except Exception` blocks. No broad catch remains in this
  file:
  - Page-level `verify_token` for `/account` (redirects to /login on
    failure): `jwt.PyJWTError`.
  - User lookup for friendly username (`get_user_by_id` + int conversion
    on `payload["sub"]`): `(sqlite3.Error, ValueError, TypeError)`.
  - Password-hash upgrade after login: `sqlite3.Error`.
  - Three token-verify-and-blacklist combos (`/account/api/profile`,
    `/account/api/get-token`, `/account/api/regenerate`):
    `(jwt.PyJWTError, sqlite3.Error)`.
  - `expires_in_seconds` datetime arithmetic on token-info responses:
    `(TypeError, ValueError, AttributeError)`.

### Notes
- No behaviour change. 184 tests pass.

## [1.2.44] - 2026-05-09

### Changed
- Closed `mcp/token_manager.py` for the audit's A1 finding by narrowing
  all three `except Exception` blocks. No broad catch remains:
  - Encrypt + persist refresh token: `(sqlite3.Error, ValueError)`.
    `encrypt_token` raises `ValueError` on missing/malformed key; the
    DB write surfaces `sqlite3.Error`. Both are non-fatal — the
    in-memory cache keeps refresh working until process restart.
  - Decrypt + cache load on startup: `(sqlite3.Error, ValueError)`.
  - OAuth2 refresh-flow outer wrap: `(httpx.HTTPError,
    json.JSONDecodeError, ValueError, KeyError, sqlite3.Error)` —
    HTTP POST + JSON parse + audit/store DB writes.

### Notes
- No behaviour change. 184 tests pass.

## [1.2.43] - 2026-05-09

### Security
- Closed the silent suppression in `mcp/health.py`: the
  `notifications/initialized` best-effort send during health-check
  initialize previously swallowed all exceptions with `pass`. It now
  catches only `httpx.HTTPError` and logs at DEBUG with the affected
  server name, mirroring the equivalent fix in `mcp/proxy.py` (1.2.38).

### Changed
- Closed `mcp/health.py` for the audit's A1 finding by narrowing the
  remaining `except Exception` blocks:
  - Health-check loop guard (top of `_health_check_loop`): kept broad
    with `# noqa: BLE001` and a comment — this is an intentional
    long-running-loop backstop that must absorb anything to keep the
    checker alive between intervals.
  - Token-refresh attempt during 401 handling: `(httpx.HTTPError,
    sqlite3.Error, ValueError, KeyError)`.
  - Per-server check fallback (after specific TimeoutException /
    HTTPStatusError): `(httpx.HTTPError, json.JSONDecodeError,
    ValueError, KeyError, sqlite3.Error, RuntimeError)`.
  - Initialize attempt outer: `(httpx.HTTPError, json.JSONDecodeError,
    ValueError, KeyError, RuntimeError)`.

### Notes
- No behaviour change. 184 tests pass.

## [1.2.42] - 2026-05-09

### Changed
- Closed `security/logger.py` for the audit's A1 finding by narrowing
  all seven `except Exception` blocks. No broad catch remains in this
  file:
  - `log_security_event` write: `sqlite3.Error`.
  - `log_mcp_request` write: `sqlite3.Error`.
  - MCP DB size-check + auto-cleanup (PRAGMA + cleanup_old_logs):
    `(sqlite3.Error, OSError)` — cleanup also writes a JSONL archive.
  - `cleanup_old_logs`: `(sqlite3.Error, OSError)`.
  - `get_security_events`: `sqlite3.Error`.
  - `get_mcp_request_stats`: `sqlite3.Error`.
  - `get_mcp_requests` (DB → file fallback): `(sqlite3.Error, OSError,
    KeyError)`.

### Notes
- No behaviour change. 184 tests pass.

## [1.2.41] - 2026-05-09

### Changed
- Closed `auth/authorize_endpoint.py` for the audit's A1 finding by
  narrowing all six `except Exception` blocks. No broad catch remains
  in this file:
  - redirect_uri parser → `ValueError` (matches the explicit raise).
  - DCR client lookup outer wrap → `sqlite3.Error` (CIMD failures are
    already caught with a focused 400 inside the URL-client branch).
  - `update_oauth_client_last_seen` post-login → `sqlite3.Error`.
  - Rate-limit-check defensive guard → `(AttributeError, KeyError)`
    so genuine runtime errors propagate but a malformed
    `AppConfig.rate_limit` shape doesn't block /authorize.
  - Password-hash upgrade on /authorize POST → `sqlite3.Error`.
  - Authorization-code generation + audit log outer → `(sqlite3.Error,
    OSError)`.

### Notes
- No behaviour change. 184 tests pass.

## [1.2.40] - 2026-05-09

### Changed
- Closed `auth/endpoints.py` for the audit's A1 finding by narrowing
  the remaining 12 `except Exception` blocks (best-effort logs and
  JWT verify residue paths). All catches in this file now declare
  the specific exception types they handle:
  - Password-hash upgrade in /auth/login and /oauth/token: `sqlite3.Error`.
  - `update_last_login` post-login: `sqlite3.Error`.
  - JWT verify residue catches in /auth/refresh, /auth/logout and
    /auth/me (which sit after `jwt.ExpiredSignatureError` and
    `jwt.InvalidTokenError`): `jwt.PyJWTError` — covers any sibling
    PyJWT subclass while letting non-JWT runtime errors propagate.
  - `revoke_refresh_token` on logout: `sqlite3.Error`.
  - `log_auth_event` (logout audit write): `(sqlite3.Error, OSError)`
    — SQLite write plus rotating file logger.
  - Blacklist short-circuit in /auth/me (decode + DB):
    `(jwt.PyJWTError, sqlite3.Error)`.
  - Three `update_oauth_client_*` post-issue meta updates:
    `sqlite3.Error`.
- The single broad `except Exception` left in the file is the outer
  /oauth/token last-resort wrap, already annotated with
  `# noqa: BLE001` since 1.2.37.

### Notes
- No behaviour change. 184 tests pass. This release is pure narrowing
  of already-logged catches; combined with 1.2.36 (Cat A) and 1.2.37
  (Cat B), `auth/endpoints.py` is now fully audited for the A1
  finding (27 sites total, 26 narrowed + 1 intentional outer wrap).

## [1.2.39] - 2026-05-09

### Changed
- Annotated the nine intentional broad `except Exception` blocks in
  `mcp/handler.py` with `# noqa: BLE001` and explanatory comments.
  These are the JSON-RPC dispatcher backstops (one outer, eight
  per-method) that translate any escaped exception into a JSON-RPC
  `-32603` internal-error response so the MCP client never sees a
  Python traceback. They were already logging via `logger.exception`;
  this release just documents the intent for future reviewers.
- Narrowed the two non-backstop catches:
  - `_handle_initialize` capabilities discovery now catches only
    `(httpx.HTTPError, json.JSONDecodeError, ValueError, KeyError,
    RuntimeError, sqlite3.Error)` — the same exception domain as
    `proxy._fetch_capabilities_from_server`.
  - `_log_mcp` security-log helper now catches only
    `(sqlite3.Error, OSError)` so unrelated runtime errors propagate.

### Notes
- No behaviour change. 184 tests pass.

## [1.2.38] - 2026-05-09

### Security
- Closed four silent-suppression sites in `mcp/proxy.py` that were
  swallowing exceptions with `pass`, `continue`, or `return []` and
  no log line:
  - `notifications/initialized` best-effort send (post-init handshake).
  - Broadcast lookup of a `resource_uri` across backend servers.
  - Per-server `resources/templates/list` fetch.
  - Broadcast lookup of a `prompt_name` across backend servers.

  Each now logs the failure at DEBUG with the affected server and
  identifier, so operators can correlate degraded backend behaviour
  with broadcast iteration.

### Changed
- Narrowed the seven other broad `except Exception` blocks in
  `mcp/proxy.py` to the types that can actually surface from
  `httpx.AsyncClient` calls plus our own JSON parsing:
  `(httpx.HTTPError, json.JSONDecodeError, ValueError, KeyError)`,
  with `sqlite3.Error` added where the block also writes to SQLite
  (token-refresh path, tools-fetch fallback). Truly unexpected errors
  now propagate instead of being relabelled.
- The single intentional broad catch left in place is the one in
  `call_tool` that mirrors any exception onto the dedup-inflight
  Future before re-raising. It now carries `# noqa: BLE001` and a
  comment explaining why a wide catch is required there.
- The capabilities-fetch fallback also accepts `RuntimeError` so
  backends that turn a JSON-RPC "already initialized" response into
  a Python exception continue to be handled gracefully (caught by
  `tests/test_mcp_proxy.py::test_fetch_capabilities_handles_already_initialized_as_non_fatal`).

### Notes
- No behaviour change for any documented happy/error path; the
  184-test suite still passes.

## [1.2.37] - 2026-05-09

### Security
- Narrowed 10 last-resort `except Exception` blocks in
  `auth/endpoints.py` (audit Category B):
  - The four request-body parsers (`/auth/register`, `/auth/login`,
    `/auth/refresh`, `/auth/logout`) now catch only
    `(json.JSONDecodeError, TypeError)` for the post-Pydantic fallback,
    so genuinely unexpected exceptions surface instead of being
    relabelled as "Invalid request body".
  - User creation (`create_user` block) catches only
    `(sqlite3.Error, OSError)`.
  - Login/refresh token issuance and persistence catch only
    `(jwt.PyJWTError, sqlite3.Error)` (login refresh-token save also
    catches `ValueError` for the explicit `raise` on a missing `exp`).
  - Logout blacklist catches only `(sqlite3.Error, ValueError, OSError)`.
- The single broad catch left in place is the outer last-resort wrap
  around `/oauth/token`'s ~570-line grant dispatch. It is now annotated
  with a comment and an explicit `# noqa: BLE001` so reviewers see it
  is intentional.

### Notes
- No behaviour change for any documented happy or error path; the
  existing integration tests for login / refresh / logout / register /
  oauth_token continue to pass unchanged.

## [1.2.36] - 2026-05-09

### Security
- Narrowed silent-fallback helpers in `auth/endpoints.py`. The three
  affected helpers were swallowing every exception class and returning
  defaults with no log line, which masked configuration / parser bugs:
  - `_get_token_ttl` and `_get_password_policy` now catch only
    `RuntimeError` from `get_settings_manager()` and log at DEBUG. Any
    other failure surfaces normally.
  - `_parse_basic_auth` now catches only
    `(binascii.Error, UnicodeDecodeError, ValueError)` and logs at
    DEBUG. Headers without a `:` separator are detected explicitly
    instead of by exception, fixing the previous reliance on
    `str.split(":", 1)` raising on missing separator (which it does
    not — the prior fallback path was effectively dead code).

### Added
- `tests/test_endpoints_helpers.py` with 11 characterization tests
  covering happy/fallback paths for the three helpers, including
  `Basic` auth parsing edge cases (missing/non-Basic scheme,
  malformed base64, invalid UTF-8, no colon, password with embedded
  colons).

## [1.2.35] - 2026-05-09

### Security
- Narrowed broad `except Exception: pass` blocks in `auth/token_service.py`:
  - `verify_token` failures during reuse are now caught only as
    `jwt.PyJWTError` and logged at DEBUG.
  - `is_token_blacklisted` errors are caught only as `sqlite3.Error` and
    logged at WARNING; the caller still rotates safely.
  - Failures of `blacklist_token` (single-session enforcement and
    explicit rotation) are caught only as `sqlite3.Error` and logged at
    ERROR with `exc_info`. Previously they were silently swallowed,
    which meant a transient DB error could leave the previous session
    valid until natural expiry without any operator visibility.
- `_parse_expires_at` now catches `(ValueError, TypeError)` instead of
  bare `Exception`, so unexpected runtime errors no longer surface as
  silent `None`.

### Added
- `tests/test_token_service.py`: 22 characterization tests covering token
  reuse, JTI-mismatch rotation, garbage-input handling, single-session
  enforcement, admin/user store separation, and rotation blacklisting.
  The module previously had 0% coverage.

## [1.2.34] - 2026-05-09

### Security
- **CIMD (Client ID Metadata Documents)**: When `/authorize` receives a
  URL-formatted `client_id`, the gateway now fetches the metadata document
  per the MCP authorization spec and `draft-ietf-oauth-client-id-metadata-document-00`,
  then exact-matches the request's `redirect_uri` against
  `metadata.redirect_uris`. Replaces the previous same-origin fallback,
  closing the path-on-legitimate-host redirect risk.
- SSRF protection on metadata fetch: HTTPS only, non-empty path component,
  refusal of private/loopback/link-local/reserved targets (incl. AWS
  instance-metadata `169.254.169.254` and IPv6 `::1`), 1 MB body cap, 5s
  timeout, no redirects.

### Added
- `auth/cimd.py` module with metadata fetch, validation, and an in-memory
  cache that honours `Cache-Control` `max-age` / `no-store`.
- 22 unit tests for CIMD plus 4 integration tests on `/authorize`.

## [1.2.33] - 2026-05-09

### Security
- **OAuth scope allowlist** (OAuth 2.1 §3.3 / RFC 6749 §3.3): `/authorize`
  and `/oauth/register` now reject any scope outside
  `AuthConfig.allowed_scopes` (default: `openid`, `profile`, `email`,
  `offline_access`). Configurable via `AUTH_ALLOWED_SCOPES`.

### Changed
- `.well-known/oauth-authorization-server` and
  `.well-known/openid-configuration` derive `scopes_supported` from the
  configured allowlist; `code_challenge_methods_supported` is now `["S256"]`
  only (matches the enforcement added in 1.2.32).
- `.well-known/oauth-protected-resource` no longer advertises
  `offline_access` in `scopes_supported` — the MCP authorization spec says
  resource metadata SHOULD NOT include it.

### Added
- `utils.validate_scopes()` helper.

## [1.2.32] - 2026-05-09

### Security
- **PKCE enforcement** (OAuth 2.1 §4.1.1 / RFC 7636 / MCP authorization
  spec): `/authorize` rejects requests without `code_challenge`; only
  `S256` is accepted as `code_challenge_method`. The token endpoint
  refuses to exchange any code that lacks a bound challenge or whose
  method is not `S256` (defense in depth). PKCE comparison switched to
  `hmac.compare_digest`.

### Repository
- Removed `tests/` from `.gitignore`. The full test suite (115 tests
  prior to this release) now ships in the repository instead of living
  only on the maintainer's machine.

## [1.2.31] - 2026-05-09

### Security
- Replaced raw `==` comparisons with `hmac.compare_digest` for the DCR
  initial access token (`auth/dcr_endpoints.py`) and the OAuth client
  secret hash (`auth/client_store.py`), closing two timing-side-channel
  paths.
- The auto-generated `JWT_SECRET_KEY` is no longer printed to `stderr`
  on first run; the operator is pointed to a generation command instead.

### Changed
- Added `.flake8` configuration that defers line length to `black` and
  excludes inline-HTML files. `make lint` now passes with zero warnings.
- Hoisted late imports out of `admin/routes.py` to fix `E402`.

## [1.2.30] - 2026-05-09

### Added
- `Makefile` consolidating dev, build, release, and Docker workflows
  (`make help` for a list). Replaces the ad-hoc `scripts/publish.sh`,
  which has been removed.
- `make docker-release` rebuilds the container with the current
  `GIT_COMMIT` injected so the admin footer reports the right commit.

### Fixed
- Replaced deprecated `datetime.datetime.utcnow()` with timezone-aware
  `datetime.now(timezone.utc)` in `logging_config.py`,
  `admin/logs_api.py`, and `security/mcp_auditor.py`. The previous
  combination of naive `utcnow()` and `+ "Z"` produced ISO timestamps
  that were technically correct but, when compared with timezone-aware
  values, would have raised `TypeError`.

## [1.2.29] - 2026-04-16

### Fixed
- Applied configured backend `tool_prefix` values to tool names returned from the
  aggregated `/mcp` endpoint while preserving raw backend names on per-server
  endpoints.
- Mapped prefixed aggregate tool names back to raw backend tool names for
  `tools/call`, keeping prefixed listings and execution routing consistent.

## [1.2.28] - 2026-04-16

### Changed
- Marked the package as `Production/Stable` in PyPI metadata instead of `Beta`.
- Expanded PyPI classifiers to better reflect the runtime and deployment model:
  `Environment :: Web Environment`, `Framework :: AsyncIO`,
  `Topic :: Internet :: Proxy Servers`, `Topic :: Security :: Cryptography`,
  `Topic :: System :: Monitoring`, and
  `Topic :: System :: Systems Administration :: Authentication/Directory`.

## [1.2.27] - 2026-03-21

### Fixed
- Omitted `null` fields such as `client_secret` and `scope` from Dynamic Client
  Registration responses when those values are not issued, improving strict client
  compatibility.
- Added `id_token` to the authorization code token response when `openid` is
  requested.
- Returned `scope` in the authorization code token response for better OAuth/OIDC
  interoperability.
- Improved `/auth/me` compatibility for OIDC-style userinfo consumers.

### Changed
- Improved ChatGPT connector compatibility for OAuth, DCR, and authorization code
  flows.

[1.2.73]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.73
[1.2.72]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.72
[1.2.71]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.71
[1.2.70]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.70
[1.2.69]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.69
[1.2.68]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.68
[1.2.67]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.67
[1.2.66]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.66
[1.2.65]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.65
[1.2.64]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.64
[1.2.63]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.63
[1.2.62]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.62
[1.2.61]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.61
[1.2.60]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.60
[1.2.59]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.59
[1.2.58]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.58
[1.2.57]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.57
[1.2.56]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.56
[1.2.55]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.55
[1.2.54]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.54
[1.2.53]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.53
[1.2.52]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.52
[1.2.51]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.51
[1.2.50]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.50
[1.2.49]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.49
[1.2.48]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.48
[1.2.47]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.47
[1.2.46]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.46
[1.2.45]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.45
[1.2.44]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.44
[1.2.43]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.43
[1.2.42]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.42
[1.2.41]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.41
[1.2.40]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.40
[1.2.39]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.39
[1.2.38]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.38
[1.2.37]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.37
[1.2.36]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.36
[1.2.35]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.35
[1.2.34]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.34
[1.2.33]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.33
[1.2.32]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.32
[1.2.31]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.31
[1.2.30]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.30
[1.2.29]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.29
[1.2.28]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.28
[1.2.27]: https://github.com/loglux/authmcp-gateway/releases/tag/v1.2.27
