/** Package version, kept in step with package.json by tests/version.test.ts. */
export const VERSION = '0.5.0'

export {
  AUTHORIZE_PATH,
  GITHUB_CALLBACK_PATH,
  JWKS_PATH,
  MCP_PATH,
  METADATA_PATH,
  REGISTER_PATH,
  RESOURCE_METADATA_PATH,
  TOKEN_PATH,
} from './paths.js'
export { createOAuthServer, redirectMatches, signupMode } from './oauth-server.js'
export type { FetchFn, OAuthServer, OAuthServerOptions, SignupMode } from './oauth-server.js'
export { GrantStoreError, createMemoryGrantStore } from './grant-store.js'
export type { GrantStore } from './grant-store.js'
export { authorizeMcpRequest, resourceMetadata, resourceUrls } from './http-auth.js'
export type { AuthResult, AuthorizeConfig } from './http-auth.js'
export { GitHubAppTokenError, createAppTokenSource, gitHubDataEnv } from './github-app.js'
export type { AppTokenOptions, TokenCache, TokenSource } from './github-app.js'
export { createGitHubGrantStore } from './github-grant-store.js'
export type { GitHubGrantStoreOptions } from './github-grant-store.js'
export { fetchPinned, pinOf, validateUrl } from './ssrf-protection.js'
export type { DnsResolver, PinnedAddress, SSRFValidationResult } from './ssrf-protection.js'
export { compareToolSurface, toolSurface } from './tool-surface.js'
export type { ListedTool, ToolInputSchema, ToolList, ToolSurfaceEntry } from './tool-surface.js'
