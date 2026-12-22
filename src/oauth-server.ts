// OAuth 2.1 authorization server for a hosted MCP endpoint. Claude's OAuth
// client signs the owner in here; sign-in is delegated to GitHub, and only the
// GitHub login in OWNER_GITHUB_LOGIN gets a token. The resource server
// verifies the JWT access tokens this module signs, using the key set served
// at /oauth/jwks.
//
// The server keeps no database. The client ID (DCR), the sign-in state, the
// authorization code and the refresh token are each a JWT signed with
// <PREFIX>_OAUTH_SIGNING_KEY under its own `typ` and `aud`, so one kind never
// passes for another and none passes for an access token. The one state is the
// GrantStore the product injects: it records which codes and refresh tokens
// were spent, shared by every server instance.
//
// Ported from jobrecon's mcp/oauth-server.ts (loopback redirects on any port).
import {
  SignJWT,
  calculateJwkThumbprint,
  importJWK,
  jwtVerify,
  type CryptoKey,
  type JWK,
  type JWTPayload,
} from 'jose'
import { GrantStoreError, type GrantStore } from './grant-store.js'
import {
  AUTHORIZE_PATH,
  GITHUB_CALLBACK_PATH,
  JWKS_PATH,
  MCP_PATH,
  REGISTER_PATH,
  TOKEN_PATH,
} from './paths.js'
import {
  fetchPinned,
  pinOf,
  parseDomainList,
  validateUrl,
  type DnsResolver,
  type PinnedAddress,
} from './ssrf-protection.js'

const OWNER_LOGIN_ENV = 'OWNER_GITHUB_LOGIN'
// Optional, owner mode only. The owner's numeric GitHub user id. A login can be
// renamed and then claimed by someone else; the id never changes hands. When
// set, sign-in needs the id to match as well as the login.
const OWNER_ID_ENV = 'OWNER_GITHUB_ID'

// Open-mode subjects are `github:<id>`. A GitHub login holds no `:`, so a
// subject can never be mistaken for a login (an all-digit login included).
const GITHUB_SUBJECT_PREFIX = 'github:'
const GITHUB_SUBJECT_PATTERN = /^github:[1-9][0-9]*$/

/** A positive safe integer in decimal, as GitHub numbers its users. */
function isGithubId(value: string): boolean {
  return /^[1-9][0-9]*$/.test(value) && Number.isSafeInteger(Number(value))
}

/** Who may sign in: only `OWNER_GITHUB_LOGIN`, or any GitHub login. */
export type SignupMode = 'owner' | 'open'

/**
 * The signup mode set in `<prefix>_SIGNUP`: `open` lets any GitHub login sign
 * in, with `github:<id>` (the immutable GitHub user id) as the token subject.
 * Unset, blank or `owner` keeps the owner-only rule. Any other value also answers `owner`
 * (closed is the safe side); the servers refuse to run with such a value and
 * name the setting.
 */
export function signupMode(
  prefix: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): SignupMode {
  return parseSignup(env[`${prefix}_SIGNUP`]) ?? 'owner'
}

/** The mode a setting value names; `undefined` for a value that names none. */
export function parseSignup(value: string | undefined): SignupMode | undefined {
  const text = (value ?? '').trim().toLowerCase()
  if (text === '' || text === 'owner') return 'owner'
  return text === 'open' ? 'open' : undefined
}

const CLAUDE_REDIRECT_URI = 'https://claude.ai/api/mcp/auth_callback'
// ChatGPT's hosted redirects: the per-connector callback it uses when the
// authorization server sends no RFC 9207 `iss` back, and the legacy fixed one.
const CHATGPT_LEGACY_REDIRECT_URI = 'https://chatgpt.com/connector_platform_oauth_redirect'
const CHATGPT_CALLBACK_PREFIX = 'https://chatgpt.com/connector/oauth/'
const CHATGPT_CALLBACK_ID = /^[A-Za-z0-9_-]{1,128}$/

/** A hosted (non-loopback) redirect this server accepts; each must match exactly. */
function isHostedRedirect(value: string): boolean {
  if (value === CLAUDE_REDIRECT_URI || value === CHATGPT_LEGACY_REDIRECT_URI) return true
  if (!value.startsWith(CHATGPT_CALLBACK_PREFIX)) return false
  return CHATGPT_CALLBACK_ID.test(value.slice(CHATGPT_CALLBACK_PREFIX.length))
}

const ACCESS_TOKEN_SECONDS = 60 * 60
const REFRESH_TOKEN_SECONDS = 30 * 24 * 60 * 60
const CODE_SECONDS = 60
const STATE_SECONDS = 10 * 60
// Every endpoint must answer Claude within 10 seconds; each outbound call
// (GitHub, a client metadata document) gets half of that.
const OUTBOUND_TIMEOUT_MS = 4_000
const DOCUMENT_LIMIT = 16 * 1024
const MAX_REDIRECT_URIS = 5
const SCOPE = 'mcp'

const GITHUB_AUTHORIZE_URL = 'https://github.com/login/oauth/authorize'
const GITHUB_TOKEN_URL = 'https://github.com/login/oauth/access_token'
const GITHUB_USER_URL = 'https://api.github.com/user'

export const PREFIX_PATTERN = /^[A-Z][A-Z0-9_]*$/

// One kind of signed value per `typ` and `aud` (RFC 8725 explicit typing).
type Kind = 'client' | 'state' | 'code' | 'refresh'

const CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/
const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/

type Env = Readonly<Record<string, string | undefined>>

/**
 * An outbound GET or POST. `pin`, when given, is the address the SSRF check
 * allowed for the URL's host; the request must connect to it and not
 * resolve the host again.
 */
export type FetchFn = (input: string, init: RequestInit, pin?: PinnedAddress) => Promise<Response>

export interface OAuthServerOptions {
  /**
   * Names the product's settings: `<prefix>_OAUTH_ISSUER`,
   * `<prefix>_OAUTH_SIGNING_KEY`, `<prefix>_GITHUB_OAUTH_CLIENT_ID` and
   * `<prefix>_GITHUB_OAUTH_CLIENT_SECRET`. Upper-case letters, digits and
   * underscores, starting with a letter (for example `WANDERPAGE`).
   */
  readonly prefix: string
  /** The spent-grant record, shared by every server instance. */
  readonly grantStore: GrantStore
  /** Settings; by default `process.env`, read on each request. */
  readonly env?: Env
  /** Milliseconds since the epoch. */
  readonly now?: () => number
  readonly fetch?: FetchFn
  /**
   * The DNS lookups of the SSRF check on a client metadata document URL; by
   * default the real resolver (`dns.promises`).
   */
  readonly resolver?: DnsResolver
  readonly randomId?: () => string
}

export interface OAuthServer {
  metadata(request: Request): Response
  jwks(request: Request): Promise<Response>
  register(request: Request): Promise<Response>
  authorize(request: Request): Promise<Response>
  githubCallback(request: Request): Promise<Response>
  token(request: Request): Promise<Response>
  preflight(): Response
}

type Checked<T> =
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly response: Response }

// ---------------------------------------------------------------- responses

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers': 'content-type',
  'access-control-max-age': '86400',
} as const

function json(body: unknown, status = 200, extra: HeadersInit = {}): Response {
  return Response.json(body, {
    status,
    headers: { ...CORS, 'cache-control': 'no-store', ...extra },
  })
}

function oauthError(error: string, description: string, status = 400): Response {
  return json({ error, error_description: description }, status)
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function errorPage(
  status: number,
  title: string,
  message: string,
  headers: Headers = new Headers(),
): Response {
  headers.set('content-type', 'text/html; charset=utf-8')
  headers.set('cache-control', 'no-store')
  headers.set('content-security-policy', "default-src 'none'")
  headers.set('x-content-type-options', 'nosniff')
  const body = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head><body><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></body></html>`
  return new Response(body, { status, headers })
}

function redirect(location: string, headers: Headers = new Headers()): Response {
  headers.set('location', location)
  headers.set('cache-control', 'no-store')
  return new Response(null, { status: 302, headers })
}

/**
 * A 500 that names the settings at fault and never their values: `missing`
 * are unset or blank, `invalid` are set to something unusable, `detail` is a
 * fixed sentence about one setting.
 */
function configProblem(
  missing: readonly string[],
  invalid: readonly string[] = [],
  detail = '',
): Response {
  const parts = [
    missing.length > 0 ? `missing ${missing.join(', ')}` : '',
    invalid.length > 0 ? `not an https URL: ${invalid.join(', ')}` : '',
    detail,
  ].filter(part => part !== '')
  return Response.json(
    {
      error: 'server_error',
      error_description: `MCP OAuth configuration: ${parts.join('; ')}`,
      missing,
      invalid,
    },
    { status: 500 },
  )
}

// ----------------------------------------------------------------- helpers

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** An https URL, or http on a loopback host for local development. */
function isSecureUrl(value: string): boolean {
  if (!URL.canParse(value)) return false
  const url = new URL(value)
  if (url.protocol === 'https:') return true
  return (
    url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]')
  )
}

/** Reads a body up to `limit` characters; undefined when it is longer. */
async function readLimited(source: Request | Response, limit: number): Promise<string | undefined> {
  const declared = Number(source.headers.get('content-length') ?? '0')
  if (declared > limit) return undefined
  const body = await source.text()
  return body.length > limit ? undefined : body
}

/** Query or form parameters; undefined when one name is given twice. */
function singleParams(params: URLSearchParams): Map<string, string> | undefined {
  const map = new Map<string, string>()
  for (const [name, value] of params) {
    if (map.has(name)) return undefined
    map.set(name, value)
  }
  return map
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return Buffer.from(digest).toString('base64url')
}

function readCookie(request: Request, name: string): string | undefined {
  const header = request.headers.get('cookie') ?? ''
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) return rest.join('=')
  }
  return undefined
}

// A client metadata document URL must be https with a path, and must not name
// the host directly. This is a cheap first filter; the SSRF check in
// fetchClientDocument resolves the host and refuses private addresses.
function isDocumentUrl(value: string): boolean {
  if (!value.startsWith('https://') || !URL.canParse(value)) return false
  const url = new URL(value)
  const host = url.hostname
  return (
    url.pathname !== '/' &&
    url.hash === '' &&
    url.username === '' &&
    url.password === '' &&
    host.includes('.') &&
    !host.startsWith('[') &&
    !/^[0-9.]+$/.test(host) &&
    !/(^|\.)(localhost|local|internal|localdomain)$/.test(host)
  )
}

// --------------------------------------------------------------- redirects

/**
 * The redirects Claude's OAuth client uses: its hosted callback, and a
 * loopback callback on any port (Claude Code, Claude Desktop).
 */
export function isAllowedRedirect(value: string): boolean {
  if (isHostedRedirect(value)) return true
  if (!URL.canParse(value)) return false
  const url = new URL(value)
  return (
    url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1') &&
    url.pathname === '/callback' &&
    url.search === '' &&
    url.hash === '' &&
    url.username === '' &&
    url.password === '' &&
    url.href === value
  )
}

/**
 * Whether `requested` is one of the `registered` redirects. The hosted
 * redirect must match exactly. A loopback redirect matches on host and path
 * whatever the port of either (RFC 8252 section 7.3): Claude Code registers
 * `http://localhost/callback` and signs in on a random port.
 */
export function redirectMatches(requested: string, registered: readonly string[]): boolean {
  if (!isAllowedRedirect(requested)) return false
  if (registered.includes(requested)) return true
  if (isHostedRedirect(requested)) return false
  const want = new URL(requested)
  return registered.some(candidate => {
    if (isHostedRedirect(candidate) || !URL.canParse(candidate)) {
      return false
    }
    const have = new URL(candidate)
    return have.hostname === want.hostname && have.pathname === want.pathname
  })
}

function redirectList(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || value.length === 0) return undefined
  if (value.length > MAX_REDIRECT_URIS) return undefined
  const list: string[] = []
  for (const item of value) {
    if (typeof item !== 'string' || !isAllowedRedirect(item)) return undefined
    list.push(item)
  }
  return list
}

// ------------------------------------------------------------------ server

interface Signer {
  readonly kid: string
  readonly privateKey: CryptoKey
  readonly publicKey: CryptoKey
  readonly publicJwk: JWK
}

interface Context {
  readonly issuer: string
  readonly signer: Signer
}

interface Claims extends JWTPayload {
  [name: string]: unknown
}

type ClientResult =
  | { readonly ok: true; readonly redirectUris: readonly string[] }
  | { readonly ok: false; readonly description: string }

function text(claims: Claims, name: string): string | undefined {
  const value = claims[name]
  return typeof value === 'string' ? value : undefined
}

/**
 * Creates the authorization server for one product. Settings come from
 * `options.env` (default `process.env`) under names derived from
 * `options.prefix`; spent grants are recorded in `options.grantStore`.
 */
export function createOAuthServer(options: OAuthServerOptions): OAuthServer {
  const { prefix, grantStore } = options
  if (typeof prefix !== 'string' || !PREFIX_PATTERN.test(prefix)) {
    throw new Error(
      'createOAuthServer: prefix must be upper-case letters, digits and underscores, starting with a letter',
    )
  }
  if (
    !isRecord(grantStore) ||
    typeof grantStore.claim !== 'function' ||
    typeof grantStore.has !== 'function'
  ) {
    throw new Error('createOAuthServer: grantStore with claim and has is required')
  }
  const slug = prefix.toLowerCase()
  const issuerEnv = `${prefix}_OAUTH_ISSUER`
  const signingKeyEnv = `${prefix}_OAUTH_SIGNING_KEY`
  const githubClientIdEnv = `${prefix}_GITHUB_OAUTH_CLIENT_ID`
  const githubClientSecretEnv = `${prefix}_GITHUB_OAUTH_CLIENT_SECRET`
  const blockedDomainsEnv = `${prefix}_SSRF_BLOCKED_DOMAINS`
  const signupEnv = `${prefix}_SIGNUP`
  const nonceCookieName = `${slug}_oauth_nonce`
  const userAgent = `${slug}-oauth`
  const kinds: Record<Kind, { readonly typ: string; readonly aud: string }> = {
    client: { typ: `${slug}-client+jwt`, aud: `urn:${slug}:client` },
    state: { typ: `${slug}-state+jwt`, aud: `urn:${slug}:state` },
    code: { typ: `${slug}-code+jwt`, aud: `urn:${slug}:code` },
    refresh: { typ: `${slug}-refresh+jwt`, aud: `urn:${slug}:refresh` },
  }

  const now = options.now ?? (() => Date.now())
  const randomId = options.randomId ?? (() => crypto.randomUUID())
  const resolver = options.resolver
  const outbound: FetchFn =
    options.fetch ??
    ((input, init, pin) =>
      pin === undefined
        ? fetch(input, init)
        : fetchPinned(input, pin, {
            headers: init.headers,
            signal: init.signal,
            // One byte over the limit, so readLimited reports the size.
            maxBytes: DOCUMENT_LIMIT + 1,
          }))
  const env = (): Env => options.env ?? process.env
  const signers = new Map<string, Signer>()

  // ---------------------------------------------------------------- settings

  function readSettings<const N extends string>(names: readonly N[]): Checked<Record<N, string>> {
    const source = env()
    const values = {} as Record<N, string>
    const missing: string[] = []
    for (const name of names) {
      const value = (source[name] ?? '').trim()
      if (value === '') missing.push(name)
      else values[name] = value
    }
    if (missing.length > 0) return { ok: false, response: configProblem(missing) }
    return { ok: true, value: values }
  }

  /** The signup mode, or the 500 that names a `<prefix>_SIGNUP` value that names none. */
  function readSignup(): Checked<SignupMode> {
    const mode = parseSignup(env()[signupEnv])
    if (mode === undefined) {
      return {
        ok: false,
        response: configProblem([], [], `${signupEnv} must be unset, owner or open`),
      }
    }
    return { ok: true, value: mode }
  }

  /**
   * The settings sign-in needs. The owner's login is required in owner mode
   * only; `owner` is `undefined` in open mode.
   */
  function readSignIn(): Checked<{
    mode: SignupMode
    owner: string | undefined
    github: Record<string, string>
  }> {
    const mode = readSignup()
    if (!mode.ok) return mode
    const names = [githubClientIdEnv, githubClientSecretEnv]
    if (mode.value === 'owner') names.push(OWNER_LOGIN_ENV)
    const settings = readSettings(names)
    if (!settings.ok) return settings
    return {
      ok: true,
      value: {
        mode: mode.value,
        owner: mode.value === 'owner' ? settings.value[OWNER_LOGIN_ENV] : undefined,
        github: settings.value,
      },
    }
  }

  /** The issuer without trailing slashes, the form signed as `iss` and published. */
  function readIssuer(): Checked<string> {
    const read = readSettings([issuerEnv])
    if (!read.ok) return read
    const value = read.value[issuerEnv]
    if (!isSecureUrl(value)) {
      return { ok: false, response: configProblem([], [issuerEnv]) }
    }
    return { ok: true, value: value.replace(/\/+$/, '') }
  }

  async function loadSigner(keyText: string): Promise<Signer | string> {
    const cached = signers.get(keyText)
    if (cached) return cached
    let jwk: JWK
    try {
      jwk = JSON.parse(keyText) as JWK
    } catch {
      return `${signingKeyEnv} is not JSON`
    }
    if (!isRecord(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.d !== 'string') {
      return `${signingKeyEnv} must be a private ES256 (EC P-256) JWK`
    }
    const publicJwk: JWK = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }
    const kid = await calculateJwkThumbprint(publicJwk)
    publicJwk.kid = kid
    publicJwk.alg = 'ES256'
    publicJwk.use = 'sig'
    const privateKey = await importJWK({ ...jwk, alg: 'ES256' }, 'ES256')
    const publicKey = await importJWK(publicJwk, 'ES256')
    if (privateKey instanceof Uint8Array || publicKey instanceof Uint8Array) {
      return `${signingKeyEnv} must be an asymmetric key`
    }
    const signer: Signer = { kid, privateKey, publicKey, publicJwk }
    signers.set(keyText, signer)
    return signer
  }

  async function readSigner(): Promise<Checked<Signer>> {
    const read = readSettings([signingKeyEnv])
    if (!read.ok) return read
    try {
      const signer = await loadSigner(read.value[signingKeyEnv])
      if (typeof signer === 'string') {
        return { ok: false, response: configProblem([], [], signer) }
      }
      return { ok: true, value: signer }
    } catch {
      return {
        ok: false,
        response: configProblem([], [], `${signingKeyEnv} is not a usable key`),
      }
    }
  }

  async function readContext(): Promise<Checked<Context>> {
    const issuer = readIssuer()
    if (!issuer.ok) return issuer
    const signer = await readSigner()
    if (!signer.ok) return signer
    return { ok: true, value: { issuer: issuer.value, signer: signer.value } }
  }

  const mcpUrlOf = (issuer: string): string => `${new URL(issuer).origin}${MCP_PATH}`

  // ----------------------------------------------------------- signed values

  async function signValue(
    ctx: Context,
    kind: Kind,
    claims: Claims,
    lifetimeSeconds?: number,
  ): Promise<string> {
    const issuedAt = Math.floor(now() / 1000)
    const jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', kid: ctx.signer.kid, typ: kinds[kind].typ })
      .setIssuer(ctx.issuer)
      .setAudience(kinds[kind].aud)
      .setIssuedAt(issuedAt)
      .setJti(randomId())
    if (lifetimeSeconds !== undefined) jwt.setExpirationTime(issuedAt + lifetimeSeconds)
    return jwt.sign(ctx.signer.privateKey)
  }

  /** The claims of a value signed here for `kind`, else undefined. */
  async function openValue(ctx: Context, kind: Kind, signed: string): Promise<Claims | undefined> {
    try {
      const { payload } = await jwtVerify(signed, ctx.signer.publicKey, {
        issuer: ctx.issuer,
        audience: kinds[kind].aud,
        typ: kinds[kind].typ,
        algorithms: ['ES256'],
        currentDate: new Date(now()),
      })
      return payload
    } catch {
      return undefined
    }
  }

  function nonceCookie(value: string, maxAge: number, issuer: string): string {
    const secure = issuer.startsWith('https:') ? '; Secure' : ''
    return `${nonceCookieName}=${value}; Max-Age=${maxAge}; Path=${GITHUB_CALLBACK_PATH}; HttpOnly; SameSite=Lax${secure}`
  }

  // ----------------------------------------------------------------- clients

  async function resolveClient(ctx: Context, clientId: string): Promise<ClientResult> {
    if (clientId.startsWith('https://')) return fetchClientDocument(clientId)
    const claims = await openValue(ctx, 'client', clientId)
    const redirectUris = claims ? redirectList(claims.redirect_uris) : undefined
    if (!redirectUris) {
      return { ok: false, description: 'client_id is not a registered client' }
    }
    return { ok: true, redirectUris }
  }

  async function fetchClientDocument(clientId: string): Promise<ClientResult> {
    const bad = (description: string): ClientResult => ({
      ok: false,
      description: `client metadata document: ${description}`,
    })
    if (!isDocumentUrl(clientId)) return bad('the client_id URL is not accepted')
    let body: string | undefined
    try {
      // The host must resolve, and only to public addresses.
      const signal = AbortSignal.timeout(OUTBOUND_TIMEOUT_MS)
      const safe = await validateUrl(
        clientId,
        signal,
        resolver,
        parseDomainList(env()[blockedDomainsEnv]),
      )
      if (!safe.allowed || safe.ip === undefined) {
        return bad(`the client_id URL is refused: ${safe.error}`)
      }
      // Connect to the checked address, so DNS rebinding cannot swap it.
      const response = await outbound(
        clientId,
        { headers: { accept: 'application/json' }, redirect: 'error', signal },
        pinOf(safe.ip),
      )
      if (!response.ok) return bad(`the fetch answered ${response.status}`)
      body = await readLimited(response, DOCUMENT_LIMIT)
    } catch {
      return bad('could not be fetched')
    }
    if (body === undefined) return bad('is too large')
    let document: unknown
    try {
      document = JSON.parse(body)
    } catch {
      return bad('is not JSON')
    }
    if (!isRecord(document)) return bad('is not a JSON object')
    if (document.client_id !== clientId) return bad('client_id does not match its URL')
    // A public client only. ChatGPT's document prefers private_key_jwt but lists
    // `none` in token_endpoint_auth_methods_supported, and uses it when this server
    // advertises only `none`; such a client signs in with PKCE and no secret.
    const method = document.token_endpoint_auth_method
    const supported = document.token_endpoint_auth_methods_supported
    const canUseNone = Array.isArray(supported) && supported.includes('none')
    if (method !== undefined && method !== 'none' && !canUseNone) {
      return bad('token_endpoint_auth_method must be none')
    }
    const redirectUris = redirectList(document.redirect_uris)
    if (!redirectUris) {
      return bad(`redirect_uris must list up to ${MAX_REDIRECT_URIS} allowed redirects`)
    }
    return { ok: true, redirectUris }
  }

  // ---------------------------------------------------------------- handlers

  function metadata(): Response {
    const issuer = readIssuer()
    if (!issuer.ok) return issuer.response
    const base = issuer.value
    return json({
      issuer: base,
      authorization_endpoint: `${base}${AUTHORIZE_PATH}`,
      token_endpoint: `${base}${TOKEN_PATH}`,
      registration_endpoint: `${base}${REGISTER_PATH}`,
      jwks_uri: `${base}${JWKS_PATH}`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      client_id_metadata_document_supported: true,
      scopes_supported: [SCOPE],
    })
  }

  async function jwks(): Promise<Response> {
    const signer = await readSigner()
    if (!signer.ok) return signer.response
    return json({ keys: [signer.value.publicJwk] })
  }

  // Dynamic client registration.
  async function register(request: Request): Promise<Response> {
    const ctx = await readContext()
    if (!ctx.ok) return ctx.response
    const invalid = (description: string): Response =>
      oauthError('invalid_client_metadata', description)
    const raw = await readLimited(request, DOCUMENT_LIMIT)
    let body: unknown
    try {
      body = raw === undefined ? undefined : JSON.parse(raw)
    } catch {
      body = undefined
    }
    if (!isRecord(body)) return invalid('the body must be a JSON object')
    const redirectUris = redirectList(body.redirect_uris)
    if (!redirectUris) {
      return oauthError(
        'invalid_redirect_uri',
        `redirect_uris must list up to ${MAX_REDIRECT_URIS} of https://claude.ai/api/mcp/auth_callback, https://chatgpt.com/connector/oauth/<id>, https://chatgpt.com/connector_platform_oauth_redirect, http://localhost:<port>/callback or http://127.0.0.1:<port>/callback`,
      )
    }
    const method = body.token_endpoint_auth_method
    if (method !== undefined && method !== 'none') {
      return invalid('token_endpoint_auth_method must be none')
    }
    const clientName =
      typeof body.client_name === 'string' ? body.client_name.slice(0, 100) : undefined
    const clientId = await signValue(ctx.value, 'client', {
      redirect_uris: redirectUris,
    })
    return json(
      {
        client_id: clientId,
        client_id_issued_at: Math.floor(now() / 1000),
        redirect_uris: redirectUris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        ...(clientName === undefined ? {} : { client_name: clientName }),
      },
      201,
    )
  }

  // Starts sign-in: validates the client and the request, then sends the
  // owner to GitHub with the request sealed in `state`.
  async function authorize(request: Request): Promise<Response> {
    const ctx = await readContext()
    if (!ctx.ok) return ctx.response
    const signIn = readSignIn()
    if (!signIn.ok) return signIn.response
    const settings = signIn.value.github

    const params = singleParams(new URL(request.url).searchParams)
    if (!params) {
      return errorPage(400, 'Sign-in request refused', 'A parameter was repeated.')
    }
    const clientId = params.get('client_id') ?? ''
    const redirectUri = params.get('redirect_uri') ?? ''
    const client = clientId === '' ? undefined : await resolveClient(ctx.value, clientId)
    if (client === undefined || !client.ok) {
      return errorPage(
        400,
        'Sign-in request refused',
        client === undefined ? 'The request names no client.' : client.description,
      )
    }
    if (!redirectMatches(redirectUri, client.redirectUris)) {
      return errorPage(
        400,
        'Sign-in request refused',
        'redirect_uri is not one of the client redirects.',
      )
    }

    // The redirect is trusted from here: errors go back to the client.
    const clientState = params.get('state')
    const back = (error: string, description: string): Response => {
      const target = new URL(redirectUri)
      target.searchParams.set('error', error)
      target.searchParams.set('error_description', description)
      if (clientState !== undefined) target.searchParams.set('state', clientState)
      return redirect(target.href)
    }
    if (params.get('response_type') !== 'code') {
      return back('unsupported_response_type', 'response_type must be code')
    }
    const challenge = params.get('code_challenge') ?? ''
    if (params.get('code_challenge_method') !== 'S256' || !CHALLENGE_PATTERN.test(challenge)) {
      return back('invalid_request', 'PKCE with code_challenge_method=S256 is required')
    }
    if ((clientState ?? '').length > 512) {
      return back('invalid_request', 'state is too long')
    }
    const resource = params.get('resource')
    if (resource !== undefined && resource.replace(/\/+$/, '') !== mcpUrlOf(ctx.value.issuer)) {
      return back('invalid_target', 'resource is not this MCP server')
    }

    // Binds the sign-in to this browser: a state that came from another
    // browser fails at the callback (login CSRF).
    const nonce = randomId()
    const state = await signValue(
      ctx.value,
      'state',
      {
        cid: clientId,
        ru: redirectUri,
        cc: challenge,
        n: nonce,
        ...(clientState === undefined ? {} : { cs: clientState }),
      },
      STATE_SECONDS,
    )
    const target = new URL(GITHUB_AUTHORIZE_URL)
    target.searchParams.set('client_id', settings[githubClientIdEnv])
    target.searchParams.set('redirect_uri', `${ctx.value.issuer}${GITHUB_CALLBACK_PATH}`)
    target.searchParams.set('state', state)
    target.searchParams.set('allow_signup', 'false')
    const headers = new Headers()
    headers.append('set-cookie', nonceCookie(nonce, STATE_SECONDS, ctx.value.issuer))
    return redirect(target.href, headers)
  }

  // The signed-in GitHub account: its login, and `github:<id>` when the
  // profile carries a usable numeric id (`id` is `undefined` otherwise).
  async function githubAccount(
    ctx: Context,
    settings: Record<string, string>,
    code: string,
  ): Promise<{ login: string; id: string | undefined } | undefined> {
    const exchangeResponse = await outbound(GITHUB_TOKEN_URL, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        client_id: settings[githubClientIdEnv],
        client_secret: settings[githubClientSecretEnv],
        code,
        redirect_uri: `${ctx.issuer}${GITHUB_CALLBACK_PATH}`,
      }),
      signal: AbortSignal.timeout(OUTBOUND_TIMEOUT_MS),
    })
    if (!exchangeResponse.ok) return undefined
    const granted: unknown = await exchangeResponse.json()
    const accessToken = isRecord(granted) ? granted.access_token : undefined
    if (typeof accessToken !== 'string' || accessToken === '') return undefined
    const user = await outbound(GITHUB_USER_URL, {
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${accessToken}`,
        'x-github-api-version': '2022-11-28',
        'user-agent': userAgent,
      },
      signal: AbortSignal.timeout(OUTBOUND_TIMEOUT_MS),
    })
    if (!user.ok) return undefined
    const profile: unknown = await user.json()
    const login = isRecord(profile) ? profile.login : undefined
    if (typeof login !== 'string' || login === '') return undefined
    const id = isRecord(profile) ? profile.id : undefined
    return {
      login,
      id:
        typeof id === 'number' && Number.isSafeInteger(id) && id > 0
          ? `${GITHUB_SUBJECT_PREFIX}${id}`
          : undefined,
    }
  }

  // Finishes sign-in. Only the owner's GitHub login gets a code.
  async function githubCallback(request: Request): Promise<Response> {
    const ctx = await readContext()
    if (!ctx.ok) return ctx.response
    const signIn = readSignIn()
    if (!signIn.ok) return signIn.response
    const { owner, github: settings } = signIn.value

    const ownerId = (env()[OWNER_ID_ENV] ?? '').trim()
    if (owner !== undefined && ownerId !== '' && !isGithubId(ownerId)) {
      return configProblem([], [], `${OWNER_ID_ENV} must be the owner's numeric GitHub user id`)
    }

    const headers = new Headers()
    headers.append('set-cookie', nonceCookie('', 0, ctx.value.issuer))
    const refuse = (status: number, message: string): Response =>
      errorPage(status, 'Sign-in refused', message, headers)

    const params = singleParams(new URL(request.url).searchParams)
    const code = params?.get('code')
    const sealed = params?.get('state')
    if (!params || sealed === undefined) {
      return refuse(400, 'The sign-in response is incomplete.')
    }
    const state = await openValue(ctx.value, 'state', sealed)
    const cookie = readCookie(request, nonceCookieName)
    if (!state || cookie === undefined || cookie !== text(state, 'n')) {
      return refuse(400, 'The sign-in did not start in this browser. Start again from Claude.')
    }
    if (params.has('error') || code === undefined || code === '') {
      return refuse(400, 'GitHub did not complete the sign-in.')
    }

    let account: { login: string; id: string | undefined } | undefined
    try {
      account = await githubAccount(ctx.value, settings, code)
    } catch {
      account = undefined
    }
    if (account === undefined) {
      return refuse(502, 'GitHub could not confirm who you are. Try again.')
    }
    // Owner mode: the owner's login, as configured. Open mode: `github:<id>`,
    // the immutable GitHub user id (a login can be renamed and then claimed by
    // someone else, who would inherit the old user's subject).
    if (
      owner !== undefined &&
      (account.login.toLowerCase() !== owner.toLowerCase() ||
        (ownerId !== '' && account.id !== `${GITHUB_SUBJECT_PREFIX}${ownerId}`))
    ) {
      return refuse(
        403,
        'This server serves only its owner. Sign in with the owner GitHub account.',
      )
    }
    const subject = owner ?? account.id
    if (subject === undefined) {
      return refuse(502, 'GitHub could not confirm who you are. Try again.')
    }

    const clientId = text(state, 'cid')
    const redirectUri = text(state, 'ru')
    const challenge = text(state, 'cc')
    if (!clientId || !redirectUri || !challenge || !isAllowedRedirect(redirectUri)) {
      return refuse(400, 'The sign-in request is not valid.')
    }
    const authCode = await signValue(
      ctx.value,
      'code',
      { sub: subject, cid: clientId, ru: redirectUri, cc: challenge },
      CODE_SECONDS,
    )
    const target = new URL(redirectUri)
    target.searchParams.set('code', authCode)
    const clientState = text(state, 'cs')
    if (clientState !== undefined) target.searchParams.set('state', clientState)
    return redirect(target.href, headers)
  }

  async function signAccessToken(ctx: Context, owner: string, clientId: string): Promise<string> {
    const issuedAt = Math.floor(now() / 1000)
    return new SignJWT({ client_id: clientId, scope: SCOPE })
      .setProtectedHeader({ alg: 'ES256', kid: ctx.signer.kid, typ: 'at+jwt' })
      .setIssuer(ctx.issuer)
      .setSubject(owner)
      .setAudience(mcpUrlOf(ctx.issuer))
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + ACCESS_TOKEN_SECONDS)
      .setJti(randomId())
      .sign(ctx.signer.privateKey)
  }

  async function issueTokens(
    ctx: Context,
    owner: string,
    clientId: string,
    family: string,
  ): Promise<Response> {
    const accessToken = await signAccessToken(ctx, owner, clientId)
    const refreshToken = await signValue(
      ctx,
      'refresh',
      { sub: owner, cid: clientId, fid: family },
      REFRESH_TOKEN_SECONDS,
    )
    return json({
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TOKEN_SECONDS,
      refresh_token: refreshToken,
      scope: SCOPE,
    })
  }

  async function token(request: Request): Promise<Response> {
    const ctx = await readContext()
    if (!ctx.ok) return ctx.response
    const mode = readSignup()
    if (!mode.ok) return mode.response
    let owner: string | undefined
    if (mode.value === 'owner') {
      const settings = readSettings([OWNER_LOGIN_ENV])
      if (!settings.ok) return settings.response
      owner = settings.value[OWNER_LOGIN_ENV]
    }

    const contentType = request.headers.get('content-type') ?? ''
    if (!contentType.toLowerCase().startsWith('application/x-www-form-urlencoded')) {
      return oauthError(
        'invalid_request',
        'the token request must be application/x-www-form-urlencoded',
      )
    }
    const raw = await readLimited(request, DOCUMENT_LIMIT)
    const params = raw === undefined ? undefined : singleParams(new URLSearchParams(raw))
    if (!params) {
      return oauthError('invalid_request', 'the token request is malformed or repeats a parameter')
    }
    const clientId = params.get('client_id') ?? ''
    if (clientId === '') return oauthError('invalid_request', 'client_id is required')
    try {
      return await grant(ctx.value, owner, clientId, params)
    } catch (error) {
      if (!(error instanceof GrantStoreError)) throw error
      // Without the spent-grant record a reuse cannot be told apart from a
      // first use, so no token is issued. The detail may name the owner's
      // private data store, so it goes to the server log, not the caller;
      // only a setup step the owner must take is in the reply. It is reached
      // only with a code or refresh token this server signed for the owner.
      console.error(`${prefix} OAuth: ${error.message}`)
      return oauthError(
        'temporarily_unavailable',
        error.ownerAction
          ? `the spent-grant record is unavailable: ${error.message}`
          : 'the spent-grant record is unavailable; try again later',
        503,
      )
    }
  }

  // The subject a sealed grant may be exchanged for: in owner mode the
  // configured owner (the grant must name them); in open mode the grant's own
  // subject, which must be `github:<id>`. A grant that names a login (issued
  // before ids, or in owner mode) does not qualify, so its client signs in
  // again and gets an id subject. `undefined` when the grant does not qualify.
  function subjectOf(
    claims: Record<string, unknown>,
    owner: string | undefined,
  ): string | undefined {
    const subject = text(claims, 'sub') ?? ''
    if (owner === undefined) return GITHUB_SUBJECT_PATTERN.test(subject) ? subject : undefined
    return subject.toLowerCase() === owner.toLowerCase() ? owner : undefined
  }

  async function grant(
    ctx: Context,
    owner: string | undefined,
    clientId: string,
    params: Map<string, string>,
  ): Promise<Response> {
    const grantError = (description: string): Response => oauthError('invalid_grant', description)

    const grantType = params.get('grant_type')
    if (grantType === 'authorization_code') {
      const codeValue = params.get('code') ?? ''
      const verifier = params.get('code_verifier') ?? ''
      const redirectUri = params.get('redirect_uri') ?? ''
      if (codeValue === '' || verifier === '' || redirectUri === '') {
        return oauthError('invalid_request', 'code, code_verifier and redirect_uri are required')
      }
      const claims = await openValue(ctx, 'code', codeValue)
      if (!claims) return grantError('the authorization code is invalid or expired')
      if (text(claims, 'cid') !== clientId || text(claims, 'ru') !== redirectUri) {
        return grantError('the authorization code was issued for another client or redirect')
      }
      // Spend the code before checking the verifier, so a stolen code allows
      // one guess, not many.
      if (!(await grantStore.claim(`code:${claims.jti ?? ''}`, claims.exp ?? 0))) {
        return grantError('the authorization code was already used')
      }
      if (
        !VERIFIER_PATTERN.test(verifier) ||
        (await pkceChallenge(verifier)) !== text(claims, 'cc')
      ) {
        return grantError('the PKCE code_verifier does not match')
      }
      const subject = subjectOf(claims, owner)
      if (subject === undefined) {
        return grantError(
          owner === undefined
            ? 'the authorization code does not name a GitHub user id; sign in again'
            : 'the authorization code is not for the owner',
        )
      }
      return issueTokens(ctx, subject, clientId, randomId())
    }

    if (grantType === 'refresh_token') {
      const refreshValue = params.get('refresh_token') ?? ''
      if (refreshValue === '') {
        return oauthError('invalid_request', 'refresh_token is required')
      }
      const claims = await openValue(ctx, 'refresh', refreshValue)
      if (!claims) return grantError('the refresh token is invalid or expired')
      if (text(claims, 'cid') !== clientId) {
        return grantError('the refresh token was issued for another client')
      }
      const family = text(claims, 'fid') ?? ''
      const revoked = `family:${family}`
      if (await grantStore.has(revoked)) {
        return grantError('the refresh token was revoked')
      }
      if (!(await grantStore.claim(`refresh:${claims.jti ?? ''}`, claims.exp ?? 0))) {
        // A spent token came back: whoever holds the newer token in this
        // family may be a thief or the owner, so end the whole family. The
        // newest token in it was issued no later than now, so the revocation
        // lasts one full refresh lifetime from now, past that token's expiry.
        await grantStore.claim(revoked, Math.floor(now() / 1000) + REFRESH_TOKEN_SECONDS)
        return grantError('the refresh token was already used')
      }
      const subject = subjectOf(claims, owner)
      if (subject === undefined) {
        return grantError(
          owner === undefined
            ? 'the refresh token does not name a GitHub user id; sign in again'
            : 'the refresh token is not for the owner',
        )
      }
      return issueTokens(ctx, subject, clientId, family)
    }

    return oauthError(
      'unsupported_grant_type',
      'grant_type must be authorization_code or refresh_token',
    )
  }

  return {
    metadata,
    jwks,
    register,
    authorize,
    githubCallback,
    token,
    preflight: () => new Response(null, { status: 204, headers: CORS }),
  }
}
