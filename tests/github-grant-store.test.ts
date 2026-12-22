// The spent-grant record in the owner's private GitHub repo (REQ-GITHUB-STORE-1 to 4). GitHub and the clock are injected.
import { generateKeyPairSync } from 'node:crypto'
import { beforeEach, describe, expect, it } from 'vitest'
import { GrantStoreError, createGitHubGrantStore } from '../src/index.js'

const { privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})
const URL_OF_FILE = 'https://api.github.com/repos/owner/data/contents/product/oauth-grants.json'
const ENV = {
  TESTPROD_DATA_REPO: 'owner/data',
  TESTPROD_DATA_PATH: 'product',
  TESTPROD_GITHUB_APP_ID: '12345',
  TESTPROD_GITHUB_APP_PRIVATE_KEY: privateKey,
}

let clock: number
let file: { text: string; sha: string } | undefined
let writes: number
let failure: number | undefined
let installed: boolean
let beforeWrite: (() => void) | undefined
let bearers: string[]

async function fakeGitHub(url: string, init: RequestInit): Promise<Response> {
  if (url.endsWith('/installation')) {
    return installed ? Response.json({ id: 7 }) : Response.json({}, { status: 404 })
  }
  if (url.endsWith('/access_tokens')) {
    return Response.json(
      { token: 'installation-token', expires_at: new Date(clock + 3_600_000) },
      { status: 201 },
    )
  }
  expect(url).toBe(URL_OF_FILE)
  bearers.push(new Headers(init.headers).get('authorization') ?? '')
  if (failure !== undefined) return Response.json({}, { status: failure })
  if (init.method !== 'PUT') {
    if (file === undefined) return Response.json({}, { status: 404 })
    return Response.json({
      sha: file.sha,
      encoding: 'base64',
      content: Buffer.from(file.text).toString('base64'),
    })
  }
  beforeWrite?.()
  const body = JSON.parse(String(init.body)) as { sha?: string; content: string }
  if (body.sha !== file?.sha) return Response.json({}, { status: file === undefined ? 422 : 409 })
  writes += 1
  file = { text: Buffer.from(body.content, 'base64').toString('utf8'), sha: `sha-${writes}` }
  return Response.json({})
}

const store = (env: Record<string, string | undefined> = ENV) =>
  createGitHubGrantStore({
    prefix: 'TESTPROD',
    env,
    fetch: fakeGitHub,
    now: () => clock,
    cache: new Map(),
  })
const seconds = (ahead: number) => Math.floor(clock / 1000) + ahead
const caught = async (run: Promise<unknown>): Promise<GrantStoreError> => {
  const error = await run.catch((e: unknown) => e)
  expect(error).toBeInstanceOf(GrantStoreError)
  return error as GrantStoreError
}

beforeEach(() => {
  clock = Date.parse('2026-12-22T12:00:00Z')
  file = undefined
  writes = 0
  failure = undefined
  installed = true
  beforeWrite = undefined
  bearers = []
})

describe('REQ-GITHUB-STORE-1: one record shared by every instance', () => {
  it('claims an id once, across two server instances, with the installation token', async () => {
    expect(await store().has('code:a')).toBe(false)
    expect(await store().claim('code:a', seconds(60))).toBe(true)
    expect(await store().claim('code:a', seconds(60))).toBe(false)
    expect(await store().has('code:a')).toBe(true)
    expect(writes).toBe(1)
    expect(new Set(bearers)).toEqual(new Set(['Bearer installation-token']))
  })

  it('reads again when another instance wrote first, so only one claim of an id wins', async () => {
    beforeWrite = () => {
      beforeWrite = undefined
      file = { text: JSON.stringify({ spent: { 'code:a': seconds(60) } }), sha: 'other' }
    }
    expect(await store().claim('code:a', seconds(60))).toBe(false)
  })

  it('drops expired entries on a write and allows an expired id again', async () => {
    file = { text: JSON.stringify({ spent: { old: seconds(-1), live: seconds(60) } }), sha: 's' }
    expect(await store().claim('old', seconds(30))).toBe(true)
    expect(Object.keys((JSON.parse(file.text) as { spent: object }).spent).sort()).toEqual([
      'live',
      'old',
    ])
    clock += 120_000
    expect(await store().claim('new', seconds(30))).toBe(true)
    expect(Object.keys((JSON.parse(file.text) as { spent: object }).spent)).toEqual(['new'])
  })
})

describe('REQ-GITHUB-STORE-2: a failure rejects instead of guessing', () => {
  it('rejects without ownerAction when GitHub fails or the file is unreadable', async () => {
    failure = 500
    expect((await caught(store().claim('x', seconds(60)))).ownerAction).toBe(false)
    failure = undefined
    file = { text: 'not json', sha: 's' }
    expect((await caught(store().has('x'))).ownerAction).toBe(false)
    expect(writes).toBe(0)
  })

  it('rejects with a GrantStoreError when the body is cut off or is not JSON', async () => {
    const answer = (body: BodyInit) =>
      createGitHubGrantStore({
        prefix: 'TESTPROD',
        env: ENV,
        now: () => clock,
        cache: new Map(),
        fetch: async (url, init) =>
          url === URL_OF_FILE ? new Response(body) : fakeGitHub(url, init),
      })
    const cut = new ReadableStream({ start: c => c.error(new TypeError('terminated')) })
    expect((await caught(answer(cut).has('x'))).ownerAction).toBe(false)
    expect((await caught(answer('<html>').claim('x', seconds(60)))).ownerAction).toBe(false)
  })

  it('rejects with ownerAction when the app is not installed on the repo', async () => {
    installed = false
    const error = await caught(store().has('x'))
    expect(error.ownerAction).toBe(true)
    expect(error.message).toContain('owner/data')
  })
})

describe('REQ-GITHUB-STORE-3: settings come from the prefix and are named, never printed', () => {
  it('names each missing setting', async () => {
    const error = await caught(store({ TESTPROD_DATA_REPO: 'owner/data' }).has('x'))
    expect(error.ownerAction).toBe(true)
    expect(error.message).toBe(
      'missing TESTPROD_DATA_PATH, TESTPROD_GITHUB_APP_ID, TESTPROD_GITHUB_APP_PRIVATE_KEY',
    )
  })

  it.each([
    ['TESTPROD_DATA_REPO', 'secret-value'],
    ['TESTPROD_DATA_REPO', 'owner/..'],
    ['TESTPROD_DATA_PATH', '../secret-value'],
  ])('refuses %s=%s without its value', async (name, value) => {
    const error = await caught(store({ ...ENV, [name]: value }).has('x'))
    expect(error.message).toContain(name)
    expect(error.message).not.toContain('secret-value')
  })

  it('REQ-GITHUB-STORE-3: throws at creation for a bad prefix', () => {
    expect(() => createGitHubGrantStore({ prefix: 'bad-prefix' })).toThrow(/prefix/)
  })
})
