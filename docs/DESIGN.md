# Design

## Why

jobrecon and retire-runway each carry a ~1,300-line copy of the same OAuth server (`mcp/oauth-server.ts`,
`src/mcp/oauth-server.ts`) and its resource-server checks (`http-auth.ts`); on 2026-11-21 the copies differed in 246
lines (jobrecon added loopback redirects on any port, `redirectMatches`). wander-page and every later hosted product
need the same server. One package keeps one tested copy.

## Shape

- `createOAuthServer({ prefix, grantStore, env?, now?, fetch?, resolver?, randomId? })` returns the handlers for
  `/oauth/authorize`, `/oauth/token`, `/oauth/register`, `/oauth/jwks`, `/oauth/github/callback`, and the
  `/.well-known/oauth-authorization-server` metadata (`metadata`, `jwks`, `register`, `authorize`, `githubCallback`,
  `token`, `preflight`). The route paths are exported as constants. `prefix` is upper case (`WANDERPAGE`); the server
  throws at creation for another form, and for a `grantStore` without `claim` and `has`.
- Env names derive from `prefix`: `<PREFIX>_OAUTH_ISSUER`, `<PREFIX>_OAUTH_SIGNING_KEY`,
  `<PREFIX>_GITHUB_OAUTH_CLIENT_ID`, `<PREFIX>_GITHUB_OAUTH_CLIENT_SECRET`. Optional: `<PREFIX>_SSRF_BLOCKED_DOMAINS`, a comma-separated list added to the SSRF blocklist (from the injected `env`, not `process.env`). The owner login is `OWNER_GITHUB_LOGIN`.
  In open signup mode (`<PREFIX>_SIGNUP=open`) the token `sub` is `github:<id>`, the immutable GitHub user id from the
  `/user` profile (a positive safe integer), never the login: a renamed login can be claimed by someone else, and a
  login holds no `:`, so the two never collide. A profile without such an id answers `502` and issues no code. A code
  or refresh token whose `sub` is not `github:<id>` (one issued before ids, or in owner mode) gets `invalid_grant`, so
  the client signs in again. Owner mode keeps the configured owner login as `sub`.
  Settings are read on each request. A missing or unusable setting answers `500` with `error_description` and
  `missing` / `invalid` naming the variable; the value is never printed. No other prefix is read.
- The `typ` and `aud` of each signed value, the sign-in nonce cookie and the GitHub `user-agent` carry the lower-case
  prefix (`wanderpage-code+jwt`, `urn:wanderpage:code`, `wanderpage_oauth_nonce`), so products never mix their values.
  A product moving from its own copy of the server re-registers its clients once.
- `GrantStore { claim(id, expiresAt), has(id) }` records spent codes (`code:<jti>`), spent refresh tokens
  (`refresh:<jti>`) and revoked token families (`family:<id>`). `expiresAt` is in seconds. The package ships
  `createMemoryGrantStore` for tests and single-process use; `createGitHubGrantStore({ prefix })` for a product
  whose store is a private GitHub repo; a product on Blob or Postgres supplies its own adapter. A store rejects with `GrantStoreError`: the server then issues no
  token, logs the message, and answers `503` without it (unless `ownerAction` is set, for a setup step the owner must
  take). Any other error from a store is a bug and is not caught.
- `src/ssrf-protection.ts` guards client ID metadata document URLs: https on port 443, a host that resolves only to
  public unicast addresses, and a fetch pinned to the checked address with no redirect and a size limit.
- `authorizeMcpRequest(request, { prefix, env?, keys? })` checks the bearer token for the MCP route (`src/http-auth.ts`,
  moved from jobrecon `mcp/http-auth.ts`). It reads `<PREFIX>_OAUTH_ISSUER`, `<PREFIX>_OAUTH_JWKS_URL` and
  `<PREFIX>_OWNER_SUBJECT` on each request and accepts only an asymmetric JWT with that `iss`, `aud` = the MCP URL,
  `sub` and `exp`. Answers: `503` naming each missing or non-https setting (before the token is read), `401` with
  `WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource"` for no or an invalid
  token, `403` for another subject, `502` when the keys cannot be loaded; else `AuthInfo` for the MCP SDK.
  When the JWKS URL has the request's origin and `<PREFIX>_OAUTH_SIGNING_KEY` is set (the server and the route in one
  deployment), it verifies with that key's public half and fetches nothing (REQ-HTTPAUTH-4, saves a self-call on each
  cold start); otherwise it uses the remote key set.
  `resourceUrls(request)` builds the MCP and metadata URLs from the origin of `request.url`, never from `Host` or
  `X-Forwarded-*`. `@modelcontextprotocol/server` is a peer and dev dependency (the `AuthInfo` type only). Unlike
  jobrecon's copy it does not check `DATABASE_URL`: the product checks its own store settings.
- Stateless otherwise: client IDs (DCR), sign-in state, codes and refresh tokens are JWTs signed with the ES256 key,
  each with its own `typ` and `aud`.

Redirects: `https://claude.ai/api/mcp/auth_callback` and a loopback redirect on any port for Claude Code.

## GitHub data repo (0.4.0, 2026-12-22)

Until 0.4.0 each product kept its own copy of this code, and council, jobrecon and retire-runway each kept a copy of the
whole server. Brett: "there should never be copies anywhere". The one copy is here.

- REQ-GITHUB-APP-1 to 5: `createAppTokenSource({ prefix, appId, privateKey, repo })` mints an installation token
  narrowed to the one repo, reuses it while more than 5 minutes are left, shares one mint between callers, and rejects
  with a `GitHubAppTokenError` whose `field` is the setting to check. No error text holds the JWT, a token or the key.
- REQ-GITHUB-STORE-1: `createGitHubGrantStore({ prefix })` keeps the record in `<PREFIX>_DATA_PATH/oauth-grants.json` of
  `<PREFIX>_DATA_REPO`; a write sends the sha it read, so two instances never both claim one id. The file and its format
  are those the products' copies wrote, so a product that moves keeps its record.
- REQ-GITHUB-STORE-2: a GitHub or file failure rejects with `GrantStoreError`; `ownerAction` is set only for a setup step.
- REQ-GITHUB-STORE-3: settings are read on first use; a missing or malformed one is named, its value never printed.
- REQ-OWNER-ID: in owner mode, when `OWNER_GITHUB_ID` is set, the GitHub account's numeric id must match it as well as the
  login; an unusable value answers `500` and nobody signs in.
- REQ-HTTPAUTH-5: `resourceMetadata(request, { prefix, name })` answers the protected resource metadata document.
- `validateUrl`, `fetchPinned` and `pinOf` are exported, so a product that fetches user-given URLs uses this SSRF check.

## Tool surface (0.5.0, 2026-12-30)

`compareToolSurface(baseline, current)` (`src/tool-surface.ts`) answers one question: does a chat that loaded the
baseline tool list still work? It compares names, arguments, `required` and `type` only. Changes inside nested objects,
enums and limits are not checked, so a product's own tests still cover those. The product commits the baseline
(`tools.snapshot.json`) and compares in a test, so an additive change passes without an edit. The CLI
(`mcp-tool-surface`) returns 0 for no break, 1 for a break and 2 for a file it cannot read, and `--update` never writes
over a baseline that the current list breaks.

## Release

- REQ-OAUTH-RELEASE: When a `v*` tag is pushed (or `release.yml` is run by hand for a tag), the workflow shall run the
  tests, refuse a tag that is not `v` + the `package.json` version, `npm pack` the package, refuse a tarball without
  `dist/index.js` and `dist/index.d.ts`, and attach it to that tag's GitHub release as
  `buildproven-mcp-oauth-<version>.tgz`. It shall refuse to replace an asset that is already published.
- Why: installing the git tag runs `prepare` to build `dist/`, and pnpm 11 refuses a git dependency's install scripts
  (wander-page BUI-2099 blocked, 2026-11-21). A tarball needs no build on install.
