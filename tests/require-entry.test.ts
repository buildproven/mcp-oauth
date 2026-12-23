// REQ-OAUTH-RELEASE: a CommonJS product can load the package. JobRecon runs its local server through tsx as CommonJS,
// and an "import"-only entry fails there with ERR_PACKAGE_PATH_NOT_EXPORTED.
import { createRequire } from 'node:module'
import { describe, expect, it } from 'vitest'

describe('REQ-OAUTH-RELEASE: package entry', () => {
  it('REQ-OAUTH-RELEASE: resolves with require as well as import', () => {
    const require = createRequire(import.meta.url)
    expect(require.resolve('@buildproven/mcp-oauth')).toMatch(/dist\/index\.js$/)
  })
})
