// REQ-SURFACE-*: an MCP server keeps every tool name and argument within a major version, so a chat opened before a
// release still works. A product commits its tool list as a baseline and compares its current list with it.

/** The part of a JSON Schema this check reads; other keys pass through. */
export interface ToolInputSchema {
  properties?: Record<string, unknown>
  required?: readonly string[]
  [key: string]: unknown
}
export interface ToolSurfaceEntry {
  name: string
  inputSchema: ToolInputSchema
}
/** A tool as `tools/list` returns it. */
export interface ListedTool {
  name: string
  inputSchema?: ToolInputSchema
  [key: string]: unknown
}
/** An array of tools, or a `tools/list` result. */
export type ToolList = readonly ListedTool[] | { tools: readonly ListedTool[] }

const byName = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function withoutDescription(value: unknown): unknown {
  if (!isObject(value)) return value
  return Object.fromEntries(Object.entries(value).filter(([key]) => key !== 'description'))
}

/** The tools sorted by name, each as its name and input schema, with descriptions removed. */
export function toolSurface(list: ToolList): ToolSurfaceEntry[] {
  const tools = 'tools' in list ? list.tools : list
  return tools
    .map(({ name, inputSchema = {} }) => {
      const schema = withoutDescription(inputSchema) as ToolInputSchema
      if (isObject(schema.properties))
        schema.properties = Object.fromEntries(
          Object.entries(schema.properties).map(([arg, s]) => [arg, withoutDescription(s)]),
        )
      return { name, inputSchema: schema }
    })
    .sort((a, b) => byName(a.name, b.name))
}

/** The types an argument's schema names; undefined when it names none (it then accepts any type). */
function typesOf(schema: unknown): string[] | undefined {
  const type = isObject(schema) ? schema.type : undefined
  if (type === undefined) return undefined
  return (Array.isArray(type) ? type : [type]).map(String)
}

/** One line per change that breaks a chat holding the baseline tool list, sorted; ok when there is none. */
export function compareToolSurface(
  baseline: ToolList,
  current: ToolList,
): { ok: boolean; breaks: string[] } {
  const now = new Map(toolSurface(current).map(t => [t.name, t.inputSchema]))
  const breaks: string[] = []
  for (const { name, inputSchema: old } of toolSurface(baseline)) {
    const next = now.get(name)
    if (next === undefined) {
      breaks.push(`removed tool: ${name}`)
      continue
    }
    const nextArgs = new Map(Object.entries(next.properties ?? {}))
    for (const [arg, schema] of Object.entries(old.properties ?? {})) {
      if (!nextArgs.has(arg)) {
        breaks.push(`removed argument: ${name}.${arg}`)
        continue
      }
      const was = typesOf(schema)
      const is = typesOf(nextArgs.get(arg))
      // "number" accepts every integer, so integer -> number is a wider type.
      const accepts = (t: string) => is?.includes(t) || (t === 'integer' && is?.includes('number'))
      if (was && is && !was.every(accepts))
        breaks.push(`changed type: ${name}.${arg} (${was.join('|')} -> ${is.join('|')})`)
    }
    for (const arg of next.required ?? [])
      if (!old.required?.includes(arg)) breaks.push(`new required argument: ${name}.${arg}`)
  }
  return { ok: breaks.length === 0, breaks: breaks.sort(byName) }
}
