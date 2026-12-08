// BUI-2440: open signup uses the immutable GitHub user id as the token subject.
import { describe, expect, it } from 'vitest'
import {
  CLAUDE_REDIRECT,
  OWNER,
  PREFIX,
  createWorld,
  exchange,
  makeEnv,
  pkce,
  refresh,
  registerClient,
  signIn,
} from './support.js'
import type { Tokens, World } from './support.js'
import { githubId, githubSubject } from './github-id.js'

const SIGNUP = `${PREFIX}_SIGNUP`

type Profile = (login: string) => string

// A world whose faked GitHub answers /user with the body `profile` builds.
async function worldWith(
  profile: Profile,
  extra: Record<string, string> = { [SIGNUP]: 'open' },
): Promise<World> {
  const world = createWorld(await makeEnv(PREFIX, extra))
  const base = world.fakeFetch
  world.fakeFetch = async (input, init, pin) => {
    if (input !== 'https://api.github.com/user') return base(input, init, pin)
    const auth = new Headers(init?.headers).get('authorization') ?? ''
    return new Response(profile(auth.replace('Bearer gh-user:', '')), {
      headers: { 'content-type': 'application/json' },
    })
  }
  world.server = world.newServer()
  return world
}

const withId =
  (ids: Record<string, number>): Profile =>
  login =>
    JSON.stringify({ login, id: ids[login] })

function subOf(accessToken: string): string {
  const payload = accessToken.split('.')[1] ?? ''
  return (JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { sub: string }).sub
}

async function signInAs(
  world: World,
  login: string,
): Promise<{ clientId: string; tokens: Tokens }> {
  const clientId = await registerClient(world, [CLAUDE_REDIRECT])
  const { verifier, challenge } = pkce()
  const signed = await signIn(world, login, clientId, challenge)
  expect(signed.code).toBeDefined()
  const response = await exchange(world, clientId, signed.code ?? '', verifier)
  expect(response.status).toBe(200)
  return { clientId, tokens: (await response.json()) as Tokens }
}

describe('REQ-GHID-1: open mode uses the GitHub user id as sub', () => {
  it('REQ-GHID-1: the sub is github:<id>, not the login', async () => {
    const world = await worldWith(withId({ 'Some-User': 4242 }))
    const { tokens } = await signInAs(world, 'Some-User')
    expect(subOf(tokens.access_token)).toBe('github:4242')
  })

  it('REQ-GHID-1: a renamed account keeps its sub', async () => {
    const world = await worldWith(withId({ before: 777, after: 777 }))
    const first = await signInAs(world, 'before')
    const second = await signInAs(world, 'after')
    expect(subOf(second.tokens.access_token)).toBe(subOf(first.tokens.access_token))
  })

  it('REQ-GHID-1: a login reclaimed by a new account does not get the old sub', async () => {
    const world = await worldWith(withId({ reused: 100 }))
    const old = await signInAs(world, 'reused')
    const claimed = await worldWith(withId({ reused: 200 }))
    const next = await signInAs(claimed, 'reused')
    expect(subOf(old.tokens.access_token)).toBe('github:100')
    expect(subOf(next.tokens.access_token)).toBe('github:200')
  })

  it('REQ-GHID-1: the owner login also gets its id as sub in open mode', async () => {
    const world = await worldWith(withId({ [OWNER]: 9 }))
    const { tokens } = await signInAs(world, OWNER)
    expect(subOf(tokens.access_token)).toBe('github:9')
  })

  it('REQ-GHID-1: a refreshed access token keeps the id sub', async () => {
    const world = await worldWith(withId({ visitor: 31337 }))
    const { clientId, tokens } = await signInAs(world, 'visitor')
    const response = await refresh(world, clientId, tokens.refresh_token)
    expect(response.status).toBe(200)
    expect(subOf(((await response.json()) as Tokens).access_token)).toBe('github:31337')
  })

  it('REQ-GHID-1: the faked GitHub gives one id per login in any letter case', () => {
    expect(githubId('Mixed-Case')).toBe(githubId('mixed-case'))
    expect(githubId('one')).not.toBe(githubId('two'))
    expect(githubSubject('one')).toBe(`github:${githubId('one')}`)
  })
})

describe('REQ-GHID-2: open mode refuses a profile without a usable id', () => {
  const bad: [string, Profile][] = [
    ['no id', login => JSON.stringify({ login })],
    ['a string id', login => JSON.stringify({ login, id: '12' })],
    ['a zero id', login => JSON.stringify({ login, id: 0 })],
    ['a negative id', login => JSON.stringify({ login, id: -5 })],
    ['a fractional id', login => JSON.stringify({ login, id: 1.5 })],
    ['a null id', login => JSON.stringify({ login, id: null })],
    ['an id above the safe integer range', login => `{"login":"${login}","id":9007199254740993}`],
  ]
  it.each(bad)('REQ-GHID-2: %s gets 502 and no code', async (_name, profile) => {
    const world = await worldWith(profile)
    const clientId = await registerClient(world, [CLAUDE_REDIRECT])
    const signed = await signIn(world, 'visitor', clientId, pkce().challenge)
    expect(signed.response.status).toBe(502)
    expect(signed.code).toBeUndefined()
  })
})

describe('REQ-GHID-3: owner mode is unchanged', () => {
  it('REQ-GHID-3: the owner gets the configured login as sub, with or without an id', async () => {
    const withIdProfile = await worldWith(withId({ [OWNER]: 5 }), {})
    const noId = await worldWith(login => JSON.stringify({ login }), {})
    expect(subOf((await signInAs(withIdProfile, OWNER)).tokens.access_token)).toBe(OWNER)
    expect(subOf((await signInAs(noId, OWNER)).tokens.access_token)).toBe(OWNER)
  })

  it('REQ-GHID-3: another login still gets 403 in owner mode', async () => {
    const world = await worldWith(withId({ stranger: 6 }), {})
    const clientId = await registerClient(world, [CLAUDE_REDIRECT])
    const signed = await signIn(world, 'stranger', clientId, pkce().challenge)
    expect(signed.response.status).toBe(403)
    expect(signed.code).toBeUndefined()
  })
})

describe('REQ-GHID-4: open mode refuses a grant whose sub is a login', () => {
  // An owner-mode grant has the same shape as one issued before ids: its sub is
  // a login. The same key and grant store then serve in open mode.
  async function legacyRefresh(login: string): Promise<Response> {
    const world = await worldWith(withId({ [login]: 12345 }), { OWNER_GITHUB_LOGIN: login })
    const { clientId, tokens } = await signInAs(world, login)
    expect(subOf(tokens.access_token)).toBe(login)
    world.server = world.newServer({ [SIGNUP]: 'open' })
    return refresh(world, clientId, tokens.refresh_token)
  }

  it('REQ-GHID-4: a refresh token whose sub is a login gets invalid_grant', async () => {
    const response = await legacyRefresh('Legacy-User')
    expect(response.status).toBe(400)
    const body = (await response.json()) as { error: string; error_description: string }
    expect(body.error).toBe('invalid_grant')
    expect(body.error_description).toContain('sign in again')
  })

  it('REQ-GHID-4: an all-digit login sub is refused, so it never matches an id subject', async () => {
    const response = await legacyRefresh('12345')
    expect(response.status).toBe(400)
    expect(((await response.json()) as { error: string }).error).toBe('invalid_grant')
  })

  it('REQ-GHID-4: a code whose sub is a login gets invalid_grant', async () => {
    const world = await worldWith(withId({ [OWNER]: 1 }), {})
    const clientId = await registerClient(world, [CLAUDE_REDIRECT])
    const { verifier, challenge } = pkce()
    const signed = await signIn(world, OWNER, clientId, challenge)
    world.server = world.newServer({ [SIGNUP]: 'open' })
    const response = await exchange(world, clientId, signed.code ?? '', verifier)
    expect(response.status).toBe(400)
    expect(((await response.json()) as { error: string }).error).toBe('invalid_grant')
  })

  it('REQ-GHID-4: a refresh token with an id sub still refreshes in open mode', async () => {
    const world = await worldWith(withId({ fresh: 55 }))
    const { clientId, tokens } = await signInAs(world, 'fresh')
    const response = await refresh(world, clientId, tokens.refresh_token)
    expect(response.status).toBe(200)
  })
})
