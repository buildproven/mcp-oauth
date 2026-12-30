// REQ-SURFACE-CLI: exit codes, output lines and the --update write.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { main } from '../src/tool-surface-cli.js'

let dir: string
let lines: string[]
const write = (line: string) => void lines.push(line)
const file = (name: string, value: unknown) => {
  const path = join(dir, name)
  writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value))
  return path
}
const one = [{ name: 'a', description: 'x', inputSchema: { type: 'object' } }]
const two = [{ name: 'b', inputSchema: { type: 'object' } }, ...one]

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'surface-'))
  lines = []
})
afterEach(() => rmSync(dir, { recursive: true, force: true }))

it('REQ-SURFACE-CLI returns 0 and the tool count when nothing breaks', () => {
  expect(main([file('b.json', one), file('c.json', { tools: two })], write)).toBe(0)
  expect(lines).toEqual(['tool surface ok: 2 tools'])
})

it('REQ-SURFACE-CLI returns 1 and one line per break', () => {
  expect(main([file('b.json', two), file('c.json', [])], write)).toBe(1)
  expect(lines).toEqual(['removed tool: a', 'removed tool: b'])
})

it('REQ-SURFACE-CLI --update writes the new surface when nothing breaks', () => {
  const baseline = file('b.json', one)
  expect(main(['--update', baseline, file('c.json', two)], write)).toBe(0)
  const wanted = [
    { name: 'a', inputSchema: { type: 'object' } },
    { name: 'b', inputSchema: { type: 'object' } },
  ]
  expect(readFileSync(baseline, 'utf8')).toBe(`${JSON.stringify(wanted, null, 2)}\n`)
})

it('REQ-SURFACE-CLI --update leaves the baseline alone on a break', () => {
  const baseline = file('b.json', two)
  const before = readFileSync(baseline)
  expect(main(['--update', baseline, file('c.json', one)], write)).toBe(1)
  expect(readFileSync(baseline)).toEqual(before)
  expect(lines).toEqual(['removed tool: b'])
})

it('REQ-SURFACE-CLI returns 2 naming a file it cannot read', () => {
  const good = file('b.json', one)
  for (const bad of [join(dir, 'none.json'), file('bad.json', '{'), file('not-tools.json', {})]) {
    lines = []
    expect(main([good, bad], write)).toBe(2)
    expect(lines).toHaveLength(1)
    expect(lines[0]).toContain(bad)
  }
  expect(main([good], write)).toBe(2)
})
