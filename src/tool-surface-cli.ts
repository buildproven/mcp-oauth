#!/usr/bin/env node
// REQ-SURFACE-CLI: `mcp-tool-surface [--update] <baseline.json> <current.json>`.
import { readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { compareToolSurface, toolSurface, type ToolList } from './tool-surface.js'

/** Returns the exit code: 0 no break, 1 a break, 2 bad usage or a file that cannot be read. */
export function main(argv: readonly string[], write: (line: string) => void): number {
  const update = argv[0] === '--update'
  const files = update ? argv.slice(1) : argv
  const [baselineFile, currentFile] = files
  if (files.length !== 2 || !baselineFile || !currentFile) {
    write('usage: mcp-tool-surface [--update] <baseline.json> <current.json>')
    return 2
  }
  const lists: ToolList[] = []
  for (const file of [baselineFile, currentFile]) {
    try {
      const list = JSON.parse(readFileSync(file, 'utf8')) as ToolList
      toolSurface(list) // throws when the JSON is not a tool list
      lists.push(list)
    } catch (error) {
      write(`cannot read ${file}: ${error instanceof Error ? error.message : String(error)}`)
      return 2
    }
  }
  const [baseline, current] = lists as [ToolList, ToolList]
  const { ok, breaks } = compareToolSurface(baseline, current)
  if (!ok) {
    for (const line of breaks) write(line)
    return 1
  }
  const tools = toolSurface(current)
  if (update) writeFileSync(baselineFile, `${JSON.stringify(tools, null, 2)}\n`)
  write(`tool surface ok: ${tools.length} tools`)
  return 0
}

// npm links a bin, so compare real paths.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2), line => console.log(line))
