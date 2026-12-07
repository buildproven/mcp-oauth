// Every route path the package serves or names, in one module so that the
// authorization server (oauth-server.ts) and the resource server
// (http-auth.ts) cannot drift apart.

export const AUTHORIZE_PATH = '/oauth/authorize'
export const TOKEN_PATH = '/oauth/token'
export const REGISTER_PATH = '/oauth/register'
export const JWKS_PATH = '/oauth/jwks'
export const GITHUB_CALLBACK_PATH = '/oauth/github/callback'
/** RFC 8414 authorization server metadata. */
export const METADATA_PATH = '/.well-known/oauth-authorization-server'
/** The MCP endpoint, the protected resource and the audience of access tokens. */
export const MCP_PATH = '/api/mcp'
/** Path of the RFC 9728 protected resource metadata document. */
export const RESOURCE_METADATA_PATH = '/.well-known/oauth-protected-resource'
