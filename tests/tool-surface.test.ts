// REQ-SURFACE-*: which tool list changes break a chat that is already open.
import { describe, expect, it } from 'vitest'
import * as pkg from '../src/index.js'
import { compareToolSurface, toolSurface, type ListedTool } from '../src/tool-surface.js'

const tool = (
  name: string,
  properties: Record<string, unknown> = {},
  required: string[] = [],
): ListedTool => ({
  name,
  description: `about ${name}`,
  inputSchema: { type: 'object', properties, required },
})
const text = { type: 'string', description: 'some text' }
const ask = tool('ask', { q: text, n: { type: ['string', 'null'] } }, ['q'])
const list = tool('list')
const base = [ask, list]
const breaks = (current: ListedTool[]) => compareToolSurface(base, current)

describe('REQ-SURFACE-COMPARE', () => {
  const n = { type: ['string', 'null'] }
  it.each([
    ['removed tool: list', [ask]],
    ['removed argument: ask.n', [tool('ask', { q: text }, ['q']), list]],
    ['new required argument: ask.n', [tool('ask', { q: text, n }, ['q', 'n']), list]],
    ['new required argument: list.x', [ask, tool('list', { x: text }, ['x'])]],
    [
      'changed type: ask.q (string -> number)',
      [tool('ask', { q: { type: 'number' }, n }, ['q']), list],
    ],
    [
      'changed type: ask.n (string|null -> string)',
      [tool('ask', { q: text, n: text }, ['q']), list],
    ],
  ])('%s', (line, current) => {
    expect(breaks(current)).toEqual({ ok: false, breaks: [line] })
  })

  it('lists several breaks sorted', () => {
    expect(breaks([tool('ask', { n: { type: 'number' }, z: text }, ['z'])]).breaks).toEqual([
      'changed type: ask.n (string|null -> number)',
      'new required argument: ask.z',
      'removed argument: ask.q',
      'removed tool: list',
    ])
  })
})

describe('REQ-SURFACE-ADDITIVE', () => {
  it.each([
    ['the same list', base],
    ['a new tool', [...base, tool('new', { a: text }, ['a'])]],
    ['a new optional argument', [ask, tool('list', { limit: { type: 'number' } })]],
    ['a wider type', [tool('ask', { q: { type: ['string', 'null'] }, n: {} }, ['q']), list]],
    [
      'a required argument made optional',
      [tool('ask', { q: text, n: { type: ['null', 'string'] } }), list],
    ],
    ['new descriptions', base.map(t => ({ ...t, description: 'changed' }))],
  ])('%s is not a break', (_, current) => {
    expect(breaks(current)).toEqual({ ok: true, breaks: [] })
  })

  it('integer to number is wider, number to integer is a break', () => {
    const whole = [tool('t', { n: { type: 'integer' } })]
    const any = [tool('t', { n: { type: 'number' } })]
    expect(compareToolSurface(whole, any).ok).toBe(true)
    expect(compareToolSurface(any, whole).breaks).toEqual(['changed type: t.n (number -> integer)'])
  })
})

describe('REQ-SURFACE-SHAPE', () => {
  it('takes an array or a tools/list result', () => {
    expect(toolSurface({ tools: base })).toEqual(toolSurface(base))
    expect(compareToolSurface({ tools: base }, [ask]).breaks).toEqual(['removed tool: list'])
  })

  it('sorts by name, drops descriptions and leaves its input alone', () => {
    const before = structuredClone(base)
    const surface = toolSurface([...base].reverse())
    expect(surface.map(t => t.name)).toEqual(['ask', 'list'])
    expect(JSON.stringify(surface)).not.toContain('some text')
    expect(Object.keys(surface[0] ?? {})).toEqual(['name', 'inputSchema'])
    expect(base).toEqual(before)
  })

  it('keeps an argument that is itself named description', () => {
    const surface = toolSurface([tool('t', { description: text })])
    expect(surface[0]?.inputSchema.properties).toEqual({ description: { type: 'string' } })
  })
})

it('REQ-SURFACE-EXPORT the package exports both functions', () => {
  expect(pkg.compareToolSurface).toBe(compareToolSurface)
  expect(pkg.toolSurface).toBe(toolSurface)
})
