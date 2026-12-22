// REQ-OWNER-ID: with OWNER_GITHUB_ID set, the owner is matched by numeric GitHub id as well as login, so a renamed login that
// changes hands cannot sign in. Moved from retire-runway (BUI-2540).
import { beforeAll, describe, expect, it } from 'vitest'
import { createMemoryGrantStore, createOAuthServer, resourceMetadata } from '../src/index.js'
import { CLAUDE_REDIRECT, ISSUER, OWNER, PREFIX, clientAuth, makeEnv, pkce } from './support.js'

let env: Record<string, string>
beforeAll(async () => {
  env = await makeEnv()
})

async function signIn(profile: object, extra: Record<string, string> = {}) {
  const server = createOAuthServer({
    prefix: PREFIX,
    grantStore: createMemoryGrantStore(),
    env: { ...env, ...extra },
    fetch: async url =>
      url.endsWith('/access_token')
        ? Response.json({ access_token: 'granted' })
        : Response.json(profile),
  })
  const registered = await server.register(
    new Request(`${ISSUER}/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [CLAUDE_REDIRECT], ...clientAuth() }),
    }),
  )
  const { client_id } = (await registered.json()) as { client_id: string }
  const query = new URLSearchParams({
    response_type: 'code',
    client_id,
    redirect_uri: CLAUDE_REDIRECT,
    code_challenge: pkce().challenge,
    code_challenge_method: 'S256',
  })
  const started = await server.authorize(new Request(`${ISSUER}/oauth/authorize?${query}`))
  const state = new URL(started.headers.get('location') ?? '').searchParams.get('state') ?? ''
  const cookie = (started.headers.get('set-cookie') ?? '').split(';')[0] ?? ''
  const response = await server.githubCallback(
    new Request(`${ISSUER}/oauth/github/callback?${new URLSearchParams({ code: 'c', state })}`, {
      headers: { cookie },
    }),
  )
  return { response, code: /[?&]code=/.test(response.headers.get('location') ?? '') }
}

describe('REQ-OWNER-ID: the numeric owner id', () => {
  it('REQ-OWNER-ID: signs in the owner when login and id match, and by login alone when no id is set', async () => {
    expect((await signIn({ login: OWNER, id: 42 }, { OWNER_GITHUB_ID: '42' })).code).toBe(true)
    expect((await signIn({ login: OWNER, id: 42 })).code).toBe(true)
  })

  it.each([
    ['another id', { login: OWNER, id: 43 }],
    ['no id', { login: OWNER }],
    ['another login', { login: 'someone', id: 42 }],
  ])('REQ-OWNER-ID: refuses %s with 403 and no code', async (_name, profile) => {
    const { response, code } = await signIn(profile, { OWNER_GITHUB_ID: '42' })
    expect(response.status).toBe(403)
    expect(code).toBe(false)
  })

  it.each(['abc', '0', '-1', '99999999999999999999'])(
    'REQ-OWNER-ID: fails closed naming the setting for %s',
    async value => {
      const { response, code } = await signIn({ login: OWNER, id: 42 }, { OWNER_GITHUB_ID: value })
      expect(response.status).toBe(500)
      expect(await response.text()).toContain('OWNER_GITHUB_ID')
      expect(code).toBe(false)
    },
  )
})

describe('REQ-HTTPAUTH-5: the protected resource metadata document', () => {
  const request = new Request(`${ISSUER}/.well-known/oauth-protected-resource`)
  it('REQ-HTTPAUTH-5: names the MCP URL, the issuer without a trailing slash and the product', async () => {
    const response = resourceMetadata(request, {
      prefix: PREFIX,
      env: { TESTPROD_OAUTH_ISSUER: `${ISSUER}/` },
      name: 'Test',
    })
    expect(await response.json()).toEqual({
      resource: `${ISSUER}/api/mcp`,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ['header'],
      resource_name: 'Test',
    })
  })

  it.each([{}, { TESTPROD_OAUTH_ISSUER: 'http://example.test' }])(
    'REQ-HTTPAUTH-5: answers 503 naming the issuer setting for %o',
    async settings => {
      const response = resourceMetadata(request, { prefix: PREFIX, env: settings })
      expect(response.status).toBe(503)
      expect(await response.text()).toContain('TESTPROD_OAUTH_ISSUER')
    },
  )
})
