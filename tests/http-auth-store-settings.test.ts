// BUI-2437: jobrecon moves from its own mcp/http-auth.ts to authorizeMcpRequest.
// Its copy also required DATABASE_URL and answered a configuration error with
// 500; this package never reads a store setting, and answers 503 for every
// configuration error. The product keeps its own DATABASE_URL check.
import { generateKeyPair, SignJWT } from 'jose'
import type { JWTVerifyGetKey } from 'jose'
import { beforeAll, describe, expect, it } from 'vitest'
import { authorizeMcpRequest } from '../src/index.js'
import { ISSUER, MCP_URL, OWNER, PREFIX } from './support.js'

const JWKS_URL = 'https://app.example.test/oauth/jwks'
const STORE_ENV = 'DATABASE_URL'

const env: Record<string, string | undefined> = {
  [`${PREFIX}_OAUTH_ISSUER`]: ISSUER,
  [`${PREFIX}_OAUTH_JWKS_URL`]: JWKS_URL,
  [`${PREFIX}_OWNER_SUBJECT`]: OWNER,
}

let privateKey: CryptoKey
let keys: JWTVerifyGetKey

beforeAll(async () => {
  const pair = await generateKeyPair('ES256')
  privateKey = pair.privateKey
  keys = async () => pair.publicKey
})

function sign(): Promise<string> {
  return new SignJWT({ scope: 'mcp', client_id: 'client-1' })
    .setProtectedHeader({ alg: 'ES256' })
    .setIssuer(ISSUER)
    .setAudience(MCP_URL)
    .setSubject(OWNER)
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(privateKey)
}

async function authorize(bearer: string | undefined, settings: Record<string, string | undefined>) {
  return authorizeMcpRequest(
    new Request(MCP_URL, bearer === undefined ? {} : { headers: { authorization: bearer } }),
    { prefix: PREFIX, env: settings, keys },
  )
}

describe('BUI-2437: the package does not check the product store settings', () => {
  it('a valid token passes when DATABASE_URL is not set', async () => {
    const result = await authorize(`Bearer ${await sign()}`, env)
    expect(result.ok).toBe(true)
    if (!result.ok) throw new Error('expected success')
    expect(result.value.extra).toMatchObject({ subject: OWNER })
  })

  it('a valid token passes when DATABASE_URL is blank or is not a URL', async () => {
    for (const value of ['', '   ', 'not a url']) {
      const result = await authorize(`Bearer ${await sign()}`, { ...env, [STORE_ENV]: value })
      expect(result.ok).toBe(true)
    }
  })

  it('a missing DATABASE_URL is not named in a configuration error', async () => {
    const result = await authorize(undefined, {})
    expect(result.ok).toBe(false)
    if (result.ok) throw new Error('expected a rejection')
    const body = (await result.response.json()) as {
      error_description: string
      missing: string[]
      invalid: string[]
    }
    expect(body.missing).not.toContain(STORE_ENV)
    expect(body.invalid).not.toContain(STORE_ENV)
    expect(body.error_description).not.toContain(STORE_ENV)
  })

  it('a DATABASE_URL value is never printed in a configuration error', async () => {
    const dbUrl = ['postgres://user', 'pw@db.example.test/app'].join(':')
    const result = await authorize(undefined, { [STORE_ENV]: dbUrl })
    expect(result.ok).toBe(false)
    if (result.ok) throw new Error('expected a rejection')
    const text = await result.response.text()
    expect(text).not.toContain('db.example.test')
  })
})

describe('BUI-2437: a configuration error answers 503, never 500', () => {
  const cases: ReadonlyArray<readonly [string, Record<string, string | undefined>]> = [
    ['every setting missing', {}],
    ['the issuer missing', { ...env, [`${PREFIX}_OAUTH_ISSUER`]: undefined }],
    [
      'the JWKS URL not https',
      { ...env, [`${PREFIX}_OAUTH_JWKS_URL`]: 'http://keys.example.test' },
    ],
    ['the owner subject missing', { ...env, [`${PREFIX}_OWNER_SUBJECT`]: undefined }],
    ['an unknown signup mode', { ...env, [`${PREFIX}_SIGNUP`]: 'closed' }],
  ]

  it.each(cases)(
    '%s answers 503 with no-store, before the token is read',
    async (_name, settings) => {
      const result = await authorize(`Bearer ${await sign()}`, settings)
      expect(result.ok).toBe(false)
      if (result.ok) throw new Error('expected a rejection')
      expect(result.response.status).toBe(503)
      expect(result.response.status).not.toBe(500)
      expect(result.response.headers.get('cache-control')).toBe('no-store')
      expect(result.response.headers.get('www-authenticate')).toBeNull()
    },
  )
})
