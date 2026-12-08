// The faked GitHub in `support.ts` answers /user with the login only; the real
// GitHub also returns a numeric `id`, which open signup uses as the subject.
import type { World } from './support.js'

/** The numeric GitHub user id the faked GitHub gives `login`: stable, and the same for any letter case. */
export function githubId(login: string): number {
  let id = 1000
  for (const char of login.toLowerCase()) id = (id * 31 + char.charCodeAt(0)) % 1_000_003
  return id + 1
}

/** The token subject open signup gives `login`: `github:<id>`. */
export function githubSubject(login: string): string {
  return `github:${githubId(login)}`
}

/** Makes the world's faked GitHub /user answer also carry `githubId(login)`, and rebuilds its server. */
export function withGithubIds(world: World): World {
  const base = world.fakeFetch
  world.fakeFetch = async (input, init, pin) => {
    const response = await base(input, init, pin)
    if (input !== 'https://api.github.com/user') return response
    const profile = (await response.json()) as { login: string }
    return Response.json({ ...profile, id: githubId(profile.login) })
  }
  world.server = world.newServer()
  return world
}
