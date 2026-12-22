// Installation tokens for the GitHub App that reads and writes the owner's
// data repo (REQ-GITHUB-APP-1 to 4, moved from jobrecon). GitHub and the clock are
// injected; global `fetch` is never used.
import { generateKeyPairSync } from 'node:crypto'
import { decodeJwt } from 'jose'
import { beforeEach, describe, expect, it } from 'vitest'
import { GitHubAppTokenError, REUSE_MARGIN_MS, createAppTokenSource } from '../src/github-app.js'
import type { TokenCache } from '../src/github-app.js'

const REPO = 'owner/jr-data'
const APP_ID = '12345'
const HOUR = 60 * 60 * 1000
const START = Date.parse('2026-11-12T10:00:00Z')
const { privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})

interface Call {
  url: string
  method: string
  headers: Record<string, string>
  body: unknown
}

let clock: number
let calls: Call[]
let minted: number
let cache: TokenCache
let installation: { status: number; body: unknown }
let issue: { status: number; body?: unknown } | undefined

async function fakeFetch(input: string, init: RequestInit): Promise<Response> {
  calls.push({
    url: input,
    method: init.method ?? 'GET',
    headers: init.headers as Record<string, string>,
    body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined,
  })
  if (input.endsWith('/installation')) {
    return Response.json(installation.body, { status: installation.status })
  }
  if (issue !== undefined) {
    return Response.json(issue.body ?? {}, { status: issue.status })
  }
  minted += 1
  return Response.json(
    { token: `ghs_token_${minted}`, expires_at: new Date(clock + HOUR) },
    { status: 201 },
  )
}

function source(extra: { privateKey?: string; appId?: string } = {}) {
  return createAppTokenSource({
    prefix: 'TESTPROD',
    appId: extra.appId ?? APP_ID,
    privateKey: extra.privateKey ?? privateKey,
    repo: REPO,
    fetch: fakeFetch,
    now: () => clock,
    cache,
  })
}

beforeEach(() => {
  clock = START
  calls = []
  minted = 0
  cache = new Map()
  installation = { status: 200, body: { id: 987 } }
  issue = undefined
})

describe('REQ-GITHUB-APP-1: mint an installation token for the data repo', () => {
  it('signs an app JWT, finds the installation and narrows the token to the repo', async () => {
    const token = await source().token()

    expect(token).toBe('ghs_token_1')
    expect(calls.map(call => `${call.method} ${call.url}`)).toEqual([
      `GET https://api.github.com/repos/${REPO}/installation`,
      'POST https://api.github.com/app/installations/987/access_tokens',
    ])
    expect(calls[1]?.body).toEqual({ repositories: ['jr-data'] })
    const jwt = (calls[0] as Call).headers.Authorization.replace('Bearer ', '')
    const claims = decodeJwt(jwt)
    expect(claims.iss).toBe(APP_ID)
    expect(claims.iat).toBe(START / 1000 - 60)
    expect(claims.exp).toBe(START / 1000 + 9 * 60)
  })

  it('accepts a key whose newlines are written as \\n escapes', async () => {
    const escaped = privateKey.trim().replace(/\n/g, '\\n')
    await expect(source({ privateKey: escaped }).token()).resolves.toBe('ghs_token_1')
  })

  it('names the setting when the key is not an RSA PEM key', async () => {
    const error = await source({ privateKey: 'not a key' })
      .token()
      .catch((caught: unknown) => caught)
    expect(error).toBeInstanceOf(GitHubAppTokenError)
    expect((error as GitHubAppTokenError).field).toBe('TESTPROD_GITHUB_APP_PRIVATE_KEY')
    expect(calls).toEqual([])
  })

  it('names the setting and hides the JWT when GitHub refuses it', async () => {
    installation = { status: 401, body: { message: 'bad credentials' } }
    const error = (await source()
      .token()
      .catch((caught: unknown) => caught)) as GitHubAppTokenError
    expect(error).toBeInstanceOf(GitHubAppTokenError)
    expect(error.field).toBe('TESTPROD_GITHUB_APP_PRIVATE_KEY')
    expect(error.message).not.toContain(
      (calls[0] as Call).headers.Authorization.replace('Bearer ', ''),
    )
  })

  it('fails when GitHub answers the token request with no token', async () => {
    issue = { status: 201, body: { expires_at: 'soon' } }
    await expect(source().token()).rejects.toThrow(/no token or expiry/)
  })

  it('fails when GitHub answers the lookup with no installation ID', async () => {
    installation = { status: 200, body: {} }
    await expect(source().token()).rejects.toThrow(/no installation ID/)
  })

  it('does not leak the JWT when the network fails', async () => {
    const failing = createAppTokenSource({
      prefix: 'TESTPROD',
      appId: APP_ID,
      privateKey,
      repo: REPO,
      now: () => clock,
      cache,
      fetch: async (_input, init) => {
        const jwt = (init.headers as Record<string, string>).Authorization
        throw new Error(`socket closed for ${jwt.replace('Bearer ', '')}`)
      },
    })
    const error = (await failing.token().catch((caught: unknown) => caught)) as
      GitHubAppTokenError | undefined
    expect(error).toBeInstanceOf(GitHubAppTokenError)
    expect(error?.message).toContain('could not reach GitHub')
    expect(error?.message).toContain('[redacted]')
    expect(error?.message).not.toMatch(/eyJ/)
  })
})

describe('REQ-GITHUB-APP-2: reuse a token with more than 5 minutes left', () => {
  it('reuses the cached token and shares one mint between concurrent callers', async () => {
    const tokens = source()
    const [first, second] = await Promise.all([tokens.token(), tokens.token()])
    expect(first).toBe('ghs_token_1')
    expect(second).toBe('ghs_token_1')

    clock = START + HOUR - REUSE_MARGIN_MS - 1000
    expect(await tokens.token()).toBe('ghs_token_1')
    expect(minted).toBe(1)
  })

  it('mints a new token once 5 minutes or less are left', async () => {
    const tokens = source()
    await tokens.token()

    clock = START + HOUR - REUSE_MARGIN_MS
    expect(await tokens.token()).toBe('ghs_token_2')
    expect(minted).toBe(2)
  })

  it('mints a new token after the old one expired', async () => {
    const tokens = source()
    await tokens.token()
    clock = START + 2 * HOUR
    expect(await tokens.token()).toBe('ghs_token_2')
  })

  it('mints a new token after forget() drops a refused one', async () => {
    const tokens = source()
    const first = await tokens.token()
    tokens.forget('some other token')
    expect(await tokens.token()).toBe(first)
    tokens.forget(first)
    expect(await tokens.token()).toBe('ghs_token_2')
  })

  it('does not cache a failed mint', async () => {
    issue = { status: 500, body: { message: 'down' } }
    await expect(source().token()).rejects.toThrow(/GitHub returned 500/)
    issue = undefined
    expect(await source().token()).toBe('ghs_token_1')
  })

  it('keeps tokens for different apps apart', async () => {
    const first = await source().token()
    const second = await source({ appId: '999' }).token()
    expect(first).toBe('ghs_token_1')
    expect(second).toBe('ghs_token_2')
  })
})

describe('REQ-GITHUB-APP-3: the app is not installed on the data repo', () => {
  it('names the repo and the install step when the lookup answers 404', async () => {
    installation = { status: 404, body: { message: 'Not Found' } }
    const error = (await source()
      .token()
      .catch((caught: unknown) => caught)) as GitHubAppTokenError
    expect(error).toBeInstanceOf(GitHubAppTokenError)
    expect(error.field).toBe('TESTPROD_DATA_REPO')
    expect(error.message).toContain(REPO)
    expect(error.message).toMatch(/install the app on owner\/jr-data/)
    expect(calls).toHaveLength(1)
  })

  it('names the repo and the install step when the token request answers 404', async () => {
    issue = { status: 404, body: { message: 'Not Found' } }
    await expect(source().token()).rejects.toThrow(
      /not installed on owner\/jr-data: install the app/,
    )
  })
})

describe('REQ-GITHUB-APP-4: the personal token is not read', () => {
  it('ignores TESTPROD_GITHUB_TOKEN in the process environment', async () => {
    process.env.TESTPROD_GITHUB_TOKEN = 'ghp_personal_token'
    try {
      expect(await source().token()).toBe('ghs_token_1')
      for (const call of calls) {
        expect(JSON.stringify(call)).not.toContain('ghp_personal_token')
      }
    } finally {
      delete process.env.TESTPROD_GITHUB_TOKEN
    }
  })
})
