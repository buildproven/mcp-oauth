// A GrantStore in the owner's private GitHub data repo (REQ-GITHUB-STORE-1 to 4), moved from jobrecon and
// retire-runway, whose copies kept the same file and format.
import { GrantStoreError, type GrantStore } from './grant-store.js'
import {
  GitHubAppTokenError,
  createAppTokenSource,
  gitHubDataEnv,
  type TokenCache,
} from './github-app.js'
import { PREFIX_PATTERN } from './oauth-server.js'

/** The spent-grant record, in the owner's data folder. */
const GRANTS_FILE = 'oauth-grants.json'
const LEDGER_ATTEMPTS = 4
const OUTBOUND_TIMEOUT_MS = 4_000
const REPO_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9._-]+$/

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

interface LedgerFile {
  readonly spent: Record<string, number>
  readonly sha?: string
}

export interface GitHubGrantStoreOptions {
  /**
   * The product prefix. The store reads `<prefix>_DATA_REPO` (`owner/repo`),
   * `<prefix>_DATA_PATH`, `<prefix>_GITHUB_APP_ID` and
   * `<prefix>_GITHUB_APP_PRIVATE_KEY` on first use.
   */
  readonly prefix: string
  /** Settings; by default `process.env`. */
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>
  /** Milliseconds since the epoch. */
  readonly now?: () => number
  /** Installation tokens already minted; by default one cache per process. */
  readonly cache?: TokenCache
}

/**
 * The spent-grant record as one JSON file in the owner's private data repo,
 * read and written through the GitHub contents API with a GitHub App
 * installation token. Server instances run in parallel and are recycled, so
 * the record is shared, not in memory. A write sends the sha it read, and
 * GitHub refuses it with a conflict when the file changed since; the claim
 * then reads again, so two instances never both claim one ID. Entries past
 * their expiry are dropped on each write.
 *
 * A missing or malformed setting rejects with a `GrantStoreError` that names
 * the setting (never its value) and has `ownerAction` set.
 */
export function createGitHubGrantStore(options: GitHubGrantStoreOptions): GrantStore {
  const { prefix } = options
  if (!PREFIX_PATTERN.test(prefix)) {
    throw new Error(
      'createGitHubGrantStore: prefix must be upper-case letters, digits and underscores',
    )
  }
  let opened: GrantStore | undefined
  const open = (): GrantStore => (opened ??= openLedger(options))
  return {
    has: async id => open().has(id),
    claim: async (id, expiresAt) => open().claim(id, expiresAt),
  }
}

function openLedger(input: GitHubGrantStoreOptions): GrantStore {
  const names = gitHubDataEnv(input.prefix)
  const env = input.env ?? process.env
  const setting = (name: string): string => (env[name] ?? '').trim()
  const missing = [names.repo, names.path, names.appId, names.appKey].filter(
    name => setting(name) === '',
  )
  if (missing.length > 0) throw new GrantStoreError(`missing ${missing.join(', ')}`, true)
  const repo = setting(names.repo)
  const path = setting(names.path)
  const repoName = repo.split('/')[1]
  if (!REPO_PATTERN.test(repo) || repoName === '.' || repoName === '..') {
    throw new GrantStoreError(`${names.repo} must be owner/repo`, true)
  }
  if (path.split('/').some(part => part === '.' || part === '..')) {
    throw new GrantStoreError(`${names.path} must not hold . or ..`, true)
  }
  const request = input.fetch ?? ((url: string, init: RequestInit) => globalThis.fetch(url, init))
  const now = input.now ?? (() => Date.now())
  const options = {
    repo,
    path,
    fetch: request,
    now,
    tokens: createAppTokenSource({
      prefix: input.prefix,
      appId: setting(names.appId),
      privateKey: setting(names.appKey),
      repo,
      fetch: request,
      now,
      ...(input.cache === undefined ? {} : { cache: input.cache }),
    }),
  }
  const userAgent = `${input.prefix.toLowerCase().replaceAll('_', '-')}-oauth`
  const segments = [...options.path.split('/').filter(part => part !== ''), GRANTS_FILE]
  const url = `https://api.github.com/repos/${options.repo}/contents/${segments.map(encodeURIComponent).join('/')}`
  const where = `${options.repo}/${segments.join('/')}`
  const headers = (token: string): Record<string, string> => ({
    accept: 'application/vnd.github+json',
    authorization: `Bearer ${token}`,
    'x-github-api-version': '2022-11-28',
    'user-agent': userAgent,
  })

  async function token(): Promise<string> {
    try {
      return await options.tokens.token()
    } catch (error) {
      if (!(error instanceof GitHubAppTokenError)) throw error
      // A missing install or a wrong app key is the owner's to fix; GitHub
      // being down or answering oddly is not.
      throw new GrantStoreError(
        error.message,
        error.field === names.repo || error.field === names.appKey,
      )
    }
  }

  async function send(init: RequestInit, bearer: string): Promise<Response> {
    try {
      return await options.fetch(url, {
        ...init,
        headers: headers(bearer),
        signal: AbortSignal.timeout(OUTBOUND_TIMEOUT_MS),
      })
    } catch {
      throw new GrantStoreError(`could not reach GitHub for ${where}`)
    }
  }

  async function call(init: RequestInit): Promise<Response> {
    const bearer = await token()
    const response = await send(init, bearer)
    // A token GitHub refused (revoked, or the app changed) is not reused:
    // the next request mints a new one.
    if (response.status === 401) options.tokens.forget(bearer)
    return response
  }

  async function read(): Promise<LedgerFile> {
    const response = await call({ method: 'GET' })
    if (response.status === 404) return { spent: {} }
    if (!response.ok) {
      throw new GrantStoreError(`GitHub returned ${response.status} for ${where}`)
    }
    let body: unknown
    try {
      body = await response.json()
    } catch {
      // A stalled or cut-off body, or one that is not JSON.
      throw new GrantStoreError(`could not read GitHub's answer for ${where}`)
    }
    if (
      !isRecord(body) ||
      typeof body.sha !== 'string' ||
      typeof body.content !== 'string' ||
      body.encoding === 'none'
    ) {
      throw new GrantStoreError(`${where} is not a readable file`)
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(Buffer.from(body.content, 'base64').toString('utf8'))
    } catch {
      throw new GrantStoreError(`${where} is not JSON`)
    }
    const spent = isRecord(parsed) ? parsed.spent : undefined
    if (!isRecord(spent)) {
      throw new GrantStoreError(`${where} has no spent record`)
    }
    const valid: Record<string, number> = {}
    for (const [id, expiresAt] of Object.entries(spent)) {
      if (typeof expiresAt !== 'number') {
        throw new GrantStoreError(`${where} holds an entry with no expiry`)
      }
      valid[id] = expiresAt
    }
    return { spent: valid, sha: body.sha }
  }

  const live = (ledger: LedgerFile, id: string): boolean => {
    const expiresAt = ledger.spent[id]
    return expiresAt !== undefined && expiresAt > options.now() / 1000
  }

  return {
    async has(id) {
      return live(await read(), id)
    },
    async claim(id, expiresAt) {
      for (let attempt = 1; attempt <= LEDGER_ATTEMPTS; attempt += 1) {
        const ledger = await read()
        if (live(ledger, id)) return false
        const now = options.now() / 1000
        const spent = Object.fromEntries(Object.entries(ledger.spent).filter(([, at]) => at > now))
        spent[id] = expiresAt
        const content = `${JSON.stringify({ spent }, null, 2)}\n`
        const response = await call({
          method: 'PUT',
          body: JSON.stringify({
            message: `data: oauth ${GRANTS_FILE}`,
            content: Buffer.from(content, 'utf8').toString('base64'),
            ...(ledger.sha === undefined ? {} : { sha: ledger.sha }),
          }),
        })
        if (response.ok) return true
        // 409: the file or branch moved; 422: the file appeared since the read.
        if (response.status !== 409 && response.status !== 422) {
          throw new GrantStoreError(`GitHub returned ${response.status} writing ${where}`)
        }
      }
      throw new GrantStoreError(
        `${where} kept changing during ${LEDGER_ATTEMPTS} attempts to write it`,
      )
    },
  }
}
