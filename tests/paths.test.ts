// BUI-2436: every route path lives in src/paths.ts, with the values unchanged.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import * as api from '../src/index.js'
import * as paths from '../src/paths.js'

const EXPECTED = {
  AUTHORIZE_PATH: '/oauth/authorize',
  TOKEN_PATH: '/oauth/token',
  REGISTER_PATH: '/oauth/register',
  JWKS_PATH: '/oauth/jwks',
  GITHUB_CALLBACK_PATH: '/oauth/github/callback',
  METADATA_PATH: '/.well-known/oauth-authorization-server',
  MCP_PATH: '/api/mcp',
  RESOURCE_METADATA_PATH: '/.well-known/oauth-protected-resource',
} as const

function source(name: string): string {
  return readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8')
}

describe('BUI-2436: one module for the route paths', () => {
  it('BUI-2436: src/paths.ts holds every path with its published value', () => {
    expect({ ...paths }).toEqual(EXPECTED)
  })

  it('BUI-2436: the package index exports the same values as src/paths.ts', () => {
    for (const [name, value] of Object.entries(EXPECTED)) {
      expect(api).toHaveProperty(name, value)
    }
  })

  it('BUI-2436: no other source file defines a route path', () => {
    for (const file of ['oauth-server.ts', 'http-auth.ts', 'index.ts']) {
      expect(source(file)).not.toMatch(/export const \w+_PATH\s*=/)
    }
  })
})
