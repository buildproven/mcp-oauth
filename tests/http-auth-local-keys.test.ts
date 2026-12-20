// REQ-HTTPAUTH-4: when the authorization server runs in the same deployment
// (its JWKS URL has the request's origin) and its signing key is set there, the
// resource check verifies with that key's public half and fetches nothing.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { authorizeMcpRequest } from '../src/index.js'
import { ISSUER, MCP_URL, OWNER, PREFIX, createWorld, makeEnv, ownerTokens } from './support.js'

afterEach(() => vi.unstubAllGlobals())

describe('REQ-HTTPAUTH-4: same-deployment tokens verify without a JWKS fetch', () => {
  it('REQ-HTTPAUTH-4: accepts the issued access token with no fetch', async () => {
    const env = await makeEnv()
    const world = createWorld(env)
    const { tokens } = await ownerTokens(world)
    const fetchSpy = vi.fn(() => Promise.reject(new Error('no fetch expected')))
    vi.stubGlobal('fetch', fetchSpy)
    const resourceEnv = {
      [`${PREFIX}_OAUTH_ISSUER`]: ISSUER,
      [`${PREFIX}_OAUTH_JWKS_URL`]: `${ISSUER}/oauth/jwks`,
      [`${PREFIX}_OWNER_SUBJECT`]: OWNER,
      [`${PREFIX}_OAUTH_SIGNING_KEY`]: env[`${PREFIX}_OAUTH_SIGNING_KEY`],
    }
    const result = await authorizeMcpRequest(
      new Request(MCP_URL, { headers: { authorization: `Bearer ${tokens.access_token}` } }),
      { prefix: PREFIX, env: resourceEnv },
    )
    expect(result.ok).toBe(true)
    expect(fetchSpy).not.toHaveBeenCalled()
    const forged = await authorizeMcpRequest(
      new Request(MCP_URL, {
        headers: { authorization: `Bearer ${tokens.access_token.slice(0, -4)}AAAA` },
      }),
      { prefix: PREFIX, env: resourceEnv },
    )
    expect(forged.ok).toBe(false)
    if (!forged.ok) expect(forged.response.status).toBe(401)
  })

  it('REQ-HTTPAUTH-4: a JWKS URL on another origin still uses the remote key set', async () => {
    const env = await makeEnv()
    const world = createWorld(env)
    const { tokens } = await ownerTokens(world)
    const fetchSpy = vi.fn(() => Promise.reject(new Error('offline')))
    vi.stubGlobal('fetch', fetchSpy)
    const result = await authorizeMcpRequest(
      new Request(MCP_URL, { headers: { authorization: `Bearer ${tokens.access_token}` } }),
      {
        prefix: PREFIX,
        env: {
          [`${PREFIX}_OAUTH_ISSUER`]: ISSUER,
          [`${PREFIX}_OAUTH_JWKS_URL`]: 'https://auth.elsewhere.example/oauth/jwks',
          [`${PREFIX}_OWNER_SUBJECT`]: OWNER,
          [`${PREFIX}_OAUTH_SIGNING_KEY`]: env[`${PREFIX}_OAUTH_SIGNING_KEY`],
        },
      },
    )
    expect(result.ok).toBe(false)
    expect(fetchSpy).toHaveBeenCalled()
  })
})
