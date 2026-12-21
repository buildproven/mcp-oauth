// @vitest-environment node
// REQ-OAUTH-2: ChatGPT signs in as a public client through its client ID metadata document. The document prefers
// private_key_jwt but lists `none` among token_endpoint_auth_methods_supported, and ChatGPT returns to
// https://chatgpt.com/connector/oauth/<callback id> (or the legacy connector_platform_oauth_redirect). Both must work,
// with PKCE and no secret, and nothing looser.
import { beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { isAllowedRedirect, redirectMatches } from '../src/oauth-server.js'
import {
  CIMD_URL,
  CLAUDE_REDIRECT,
  OWNER,
  authorizeParams,
  authorizeRequest,
  createWorld,
  exchange,
  makeEnv,
  pkce,
  register,
  signIn,
} from './support.js'
import type { World } from './support.js'

const CHATGPT_CALLBACK = 'https://chatgpt.com/connector/oauth/AbC_123-xyz'
const CHATGPT_LEGACY = 'https://chatgpt.com/connector_platform_oauth_redirect'

// The shape of the document ChatGPT publishes (client_id is the document's own URL in the test world).
const chatgptDocument = (redirects: string[], extra: Record<string, unknown> = {}) => ({
  client_id: CIMD_URL,
  client_name: 'ChatGPT',
  client_uri: 'https://chatgpt.com/',
  redirect_uris: redirects,
  token_endpoint_auth_method: 'private_key_jwt',
  token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
  token_endpoint_auth_signing_alg: 'RS256',
  jwks_uri: 'https://chatgpt.com/oauth/jwks.json',
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  ...extra,
})

let baseEnv: Record<string, string>
let world: World

beforeAll(async () => {
  baseEnv = await makeEnv()
})

beforeEach(() => {
  world = createWorld(baseEnv)
})

describe('REQ-OAUTH-2: ChatGPT as a public client', () => {
  it.each([
    ['its per-connector callback', CHATGPT_CALLBACK],
    ['its legacy redirect', CHATGPT_LEGACY],
  ])(
    'signs in the owner and exchanges the code with PKCE and no secret, via %s',
    async (_label, redirect) => {
      world.clientDocument = chatgptDocument([redirect])
      const { verifier, challenge } = pkce()
      const signed = await signIn(world, OWNER, CIMD_URL, challenge, { redirectUri: redirect })
      expect(signed.code).toBeDefined()
      expect(signed.response.headers.get('location')?.startsWith(`${redirect}?`)).toBe(true)
      const response = await exchange(world, CIMD_URL, signed.code ?? '', verifier, redirect)
      expect(response.status).toBe(200)
      const body = (await response.json()) as Record<string, unknown>
      expect(typeof body.access_token).toBe('string')
    },
  )

  it('still refuses a document that wants a secret and does not offer none', async () => {
    world.clientDocument = chatgptDocument([CHATGPT_CALLBACK], {
      token_endpoint_auth_method: 'client_secret_post',
      token_endpoint_auth_methods_supported: ['client_secret_post', 'private_key_jwt'],
    })
    const response = await world.server.authorize(
      authorizeRequest(
        authorizeParams(CIMD_URL, pkce().challenge, { redirect_uri: CHATGPT_CALLBACK }),
      ),
    )
    expect(response.status).toBe(400)
    expect(response.headers.get('location')).toBeNull()
  })

  it('refuses a redirect the document does not list, even another ChatGPT callback', async () => {
    world.clientDocument = chatgptDocument([CHATGPT_CALLBACK])
    const response = await world.server.authorize(
      authorizeRequest(
        authorizeParams(CIMD_URL, pkce().challenge, {
          redirect_uri: 'https://chatgpt.com/connector/oauth/other',
        }),
      ),
    )
    expect(response.status).toBe(400)
    expect(response.headers.get('location')).toBeNull()
  })

  it.each([
    ['plain http', 'http://chatgpt.com/connector/oauth/abc'],
    ['another host', 'https://chatgpt.com.evil.test/connector/oauth/abc'],
    ['a nested path', 'https://chatgpt.com/connector/oauth/abc/def'],
    ['a query', 'https://chatgpt.com/connector/oauth/abc?x=1'],
    ['a fragment', 'https://chatgpt.com/connector/oauth/abc#x'],
    ['an empty id', 'https://chatgpt.com/connector/oauth/'],
    ['a traversal', 'https://chatgpt.com/connector/oauth/../admin'],
    ['the legacy path with a query', `${CHATGPT_LEGACY}?a=1`],
  ])('rejects a ChatGPT-like redirect with %s', async (_label, uri) => {
    expect(isAllowedRedirect(uri)).toBe(false)
    const response = await register(world, { redirect_uris: [CLAUDE_REDIRECT, uri] })
    expect(response.status).toBe(400)
  })

  it('accepts ChatGPT redirects in dynamic registration and matches them exactly', async () => {
    const response = await register(world, { redirect_uris: [CHATGPT_CALLBACK, CHATGPT_LEGACY] })
    expect(response.status).toBe(201)
    expect(redirectMatches(CHATGPT_CALLBACK, [CHATGPT_CALLBACK])).toBe(true)
    expect(redirectMatches(CHATGPT_LEGACY, [CHATGPT_CALLBACK])).toBe(false)
    expect(redirectMatches(CHATGPT_CALLBACK, ['http://localhost/callback'])).toBe(false)
  })
})
